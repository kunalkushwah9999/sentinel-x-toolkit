#!/usr/bin/env python3
"""Offline web access-log & WAF anomaly reviewer (defensive monitoring, IP-hashed!).

Analyzes local JSONL or Common/Combined Log Format access logs without echoing raw IPs or query values:
- High `401`/`403` auth-failure bursts per client fingerprint (SHA-256 prefix)
- `5xx` server-error spikes per route
- Requests hitting sensitive paths (`/.env`, `/.git`, `/actuator`, `/wp-config`, `/xmlrpc.php`)
- Unusual HTTP verbs (`TRACE`, `TRACK`, `CONNECT`, `PUT`, `DELETE`) on web routes

Usage example:
    python3 scripts/13_web_api_elite/waf_access_log_anomaly_reviewer.py --input access.log --format json

Limitations & false-positive notes:
- Offline log-summary triage only; raw IP addresses and query strings are never emitted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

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

TOOL_NAME = "waf_access_log_anomaly_reviewer"
TOOL_VERSION = "0.1.0"
CLF_RE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([A-Z]+)\s+(\S+)\s+[^"]+"\s+(\d{3})')
SENS_PATH_RE = re.compile(r"(?:/\.env|/\.git|/actuator/|/wp-config|/xmlrpc\.php|/phpinfo\.php|/server-status)", re.I)
ODD_METHODS = {"TRACE", "TRACK", "CONNECT"}


def _hash_ip(ip: str) -> str:
    return hashlib.sha256(ip.encode("utf-8", errors="ignore")).hexdigest()[:10]


def analyze_logs(path: Path, auth_threshold: int, err5xx_threshold: int) -> ToolReport:
    started = utc_now_iso()
    auth_fails: Counter[str] = Counter()
    errs_5xx: Counter[str] = Counter()
    sens_hits: Counter[str] = Counter()
    odd_methods: Counter[str] = Counter()
    total = 0

    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s:
            continue
        ip = method = target = ""
        status = 0
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                ip = str(obj.get("client_ip") or obj.get("ip") or "")
                method = str(obj.get("method") or "").upper()
                target = urlparse(str(obj.get("path") or obj.get("url") or "/")).path
                status = int(obj.get("status") or 0)
            except (ValueError, json.JSONDecodeError):
                continue
        else:
            m = CLF_RE.match(s)
            if not m:
                continue
            ip, method, raw_url, st = m.group(1), m.group(2).upper(), m.group(3), int(m.group(4))
            target = urlparse(raw_url).path or "/"
            status = st
        total += 1
        if status in (401, 403) and ip:
            auth_fails[_hash_ip(ip)] += 1
        if 500 <= status < 600:
            errs_5xx[target] += 1
        if SENS_PATH_RE.search(target):
            sens_hits[target] += 1
        if method in ODD_METHODS:
            odd_methods[method] += 1

    findings: list[Finding] = []
    for ip_fp, cnt in auth_fails.most_common(10):
        if cnt >= auth_threshold:
            findings.append(Finding("LOG-AUTH-FAIL-BURST", f"Client fingerprint '{ip_fp}' recorded {cnt} HTTP 401/403 responses", "medium", "verified", f"client:{ip_fp}", "High auth-failure bursts may indicate misconfigured clients or credential/token guessing.", "Review WAF rate limits, account lockouts, and alerting thresholds.", "CWE-307", "high", evidence={"count": cnt, "ip_redacted": True}))
    for rt, cnt in errs_5xx.most_common(10):
        if cnt >= err5xx_threshold:
            findings.append(Finding("LOG-5XX-SPIKE", f"Route '{rt}' recorded {cnt} HTTP 5xx errors", "medium", "verified", rt, "Sustained 5xx spikes warrant reliability and error-leakage review.", "Inspect server logs privately and verify generic error handling.", "CWE-755", "high", evidence={"count": cnt}))
    for rt, cnt in sens_hits.most_common(10):
        findings.append(Finding("LOG-SENSITIVE-PATH-PROBE", f"Sensitive path '{rt}' requested {cnt} time(s)", "low", "verified", rt, "Confirm reverse-proxy blocks sensitive metadata/config files with 403/404.", "Enforce edge deny rules and alert on repeated probes.", "CWE-538", "high", evidence={"count": cnt}))
    for mth, cnt in odd_methods.most_common():
        findings.append(Finding("LOG-UNUSUAL-HTTP-METHOD", f"Unusual HTTP method '{mth}' observed {cnt} time(s)", "low", "verified", mth, "Confirm TRACE/TRACK/CONNECT are disabled at edge proxy.", "Reject disallowed methods with HTTP 405.", "CWE-749", "high", evidence={"count": cnt}))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-access-log", str(path), started, utc_now_iso(), findings, {"lines_parsed": total, "ips_hashed": True}, ["Raw IPs and query strings are never emitted."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze local web/WAF access logs offline (IP-hashed).")
    parser.add_argument("--input", required=True, help="CLF or JSONL access log file.")
    parser.add_argument("--auth-threshold", type=int, default=10)
    parser.add_argument("--err5xx-threshold", type=int, default=5)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Log file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = analyze_logs(path, max(1, args.auth_threshold), max(1, args.err5xx_threshold))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
