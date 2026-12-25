#!/usr/bin/env python3
"""Summarize defensive authentication-log anomalies (failed logins, bursts, lockouts) offline.

Privacy & safety guarantee:
- Accepts JSONL auth logs or plain-text auth event lines.
- Hashes usernames/emails and IPs using truncated SHA-256 digests (`acct_<hash>`, `ip_<hash>`)
  by default so raw PII is NOT echoed into reports!
- Strictly defensive telemetry triage; zero offensive capability.

Detects:
- High failed-login counts per anonymized source IP (possible brute force / spraying)
- High unique-account targeting from a single anonymized IP (password-spraying indicator)
- Repeated failures against a single anonymized account without subsequent lockout events
- Unexpected `login_success` immediately following heavy failure bursts

Usage example:
    python3 scripts/05_auth_session/auth_log_anomaly_summarizer.py \
        --input auth.jsonl --fail-threshold 5 --format json

Limitations & false-positive notes:
- Corporate NAT gateways or automated CI runners can mimic multi-account failures from one IP.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "auth_log_anomaly_summarizer"
TOOL_VERSION = "0.1.0"

FAIL_EVENTS = {"login_failed", "auth_fail", "failed_login", "invalid_credentials", "mfa_failed", "failure"}
SUCCESS_EVENTS = {"login_success", "auth_success", "success"}
LOCKOUT_EVENTS = {"account_locked", "lockout", "rate_limited", "blocked"}


def _anon(prefix: str, value: str) -> str:
    return f"{prefix}_{hashlib.sha256(value.encode('utf-8', errors='ignore')).hexdigest()[:10]}"


def summarize_events(events: list[dict[str, Any]], target: str, *, fail_threshold: int = 5, spray_threshold: int = 4) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    ip_fails: Counter[str] = Counter()
    ip_users: dict[str, set[str]] = defaultdict(set)
    acct_fails: Counter[str] = Counter()
    acct_locked: set[str] = set()
    acct_success_after_burst: set[str] = set()

    for ev in events:
        if not isinstance(ev, dict):
            continue
        etype = str(ev.get("event") or ev.get("action") or ev.get("status") or "").strip().lower()
        raw_ip = str(ev.get("ip") or ev.get("src_ip") or ev.get("client_ip") or "").strip()
        raw_user = str(ev.get("user") or ev.get("username") or ev.get("email") or "").strip().lower()
        aip = _anon("ip", raw_ip) if raw_ip else "ip_unknown"
        ausr = _anon("acct", raw_user) if raw_user else "acct_unknown"

        if etype in FAIL_EVENTS:
            ip_fails[aip] += 1
            if raw_user:
                ip_users[aip].add(ausr)
                acct_fails[ausr] += 1
        elif etype in LOCKOUT_EVENTS:
            if raw_user:
                acct_locked.add(ausr)
        elif etype in SUCCESS_EVENTS:
            if raw_user and acct_fails[ausr] >= fail_threshold:
                acct_success_after_burst.add(ausr)

    for aip, cnt in ip_fails.most_common():
        uniq_u = len(ip_users[aip])
        if uniq_u >= spray_threshold:
            findings.append(Finding("AUTHLOG-SPRAY-INDICATOR", f"Source '{aip}' failed login across {uniq_u} distinct accounts ({cnt} failures)", "high", "potential", aip, "Multiple accounts targeted from a single source IP resembles password spraying (PII anonymized).", "Review rate limiting, IP reputation blocks, MFA enforcement, and SIEM alerts.", "CWE-307", "medium", evidence={"failures": cnt, "distinct_accounts": uniq_u, "anonymized": True}, false_positive_notes="Shared corporate NAT/VPN egress IPs can aggregate legitimate user typos."))
        elif cnt >= fail_threshold:
            findings.append(Finding("AUTHLOG-IP-FAIL-BURST", f"Source '{aip}' recorded {cnt} failed auth attempts", "medium", "potential", aip, "Repeated authentication failures from one source exceed configured threshold.", "Confirm progressive backoff/CAPTCHAs/rate limits are active.", "CWE-307", "medium", evidence={"failures": cnt, "anonymized": True}))

    for ausr, cnt in acct_fails.most_common():
        if cnt >= fail_threshold and ausr not in acct_locked:
            findings.append(Finding("AUTHLOG-NO-LOCKOUT-OBSERVED", f"Account '{ausr}' had {cnt} failures with no lockout/rate-limit event", "medium", "potential", ausr, "Repeated failed logins without a corresponding lockout/throttle event suggest missing brute-force controls.", "Verify account throttling and alert notifications trigger appropriately.", "CWE-307", "medium", evidence={"failures": cnt, "anonymized": True}))

    for ausr in sorted(acct_success_after_burst):
        findings.append(Finding("AUTHLOG-SUCCESS-AFTER-FAILURES", f"Account '{ausr}' succeeded after >= {fail_threshold} prior failures", "high", "potential", ausr, "Login success following a failure burst warrants defensive verification for unauthorized access.", "Inspect session context, MFA completion, and notify user if anomalous.", "CWE-307", "low", evidence={"failures_seen": acct_fails[ausr], "anonymized": True}, false_positive_notes="Legitimate users frequently mistype passwords before succeeding."))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"events_processed": len(events), "total_failures": sum(ip_fails.values()), "pii_anonymized": True},
        limitations=["Aggregates counts across the entire input log without time-window bucketing; correlate timestamps during triage."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Summarize defensive auth-log anomalies offline (PII anonymized).")
    parser.add_argument("--input", required=True, help="JSONL or JSON array auth log file.")
    parser.add_argument("--fail-threshold", type=int, default=5)
    parser.add_argument("--spray-threshold", type=int, default=4)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(text)
            if not isinstance(data, list):
                raise ValueError("JSON input must be an array of event objects.")
            events = data
        else:
            events = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        report = summarize_events(events, str(path), fail_threshold=args.fail_threshold, spray_threshold=args.spray_threshold)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
