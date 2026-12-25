#!/usr/bin/env python3
"""Track domain expiry, transfer-lock status, and DNSSEC flags from exported RDAP/WHOIS JSON.

Supports RFC 9083 RDAP domain JSON objects (single or array) and simplified WHOIS JSON exports:
`[{"domain": "example.test", "expires_at": "...", "status": [...], "dnssec_signed": bool}]`.

Usage example:
    python3 scripts/01_passive_recon/whois_expiry_tracker.py \
        --input rdap_domains.json --warn-days 30 --format json

Limitations & false-positive notes:
- Offline analysis of exported RDAP/WHOIS JSON only; never queries live registrars.
- Redacts registrant personal emails/phones if embedded in vCard entities.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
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

TOOL_NAME = "whois_expiry_tracker"
TOOL_VERSION = "0.1.0"


def _parse_iso(raw: Any) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_domain_record(obj: dict[str, Any]) -> dict[str, Any]:
    name = str(obj.get("ldhName") or obj.get("domain") or obj.get("name") or "unknown").lower()
    exp = _parse_iso(obj.get("expires_at") or obj.get("expiration_date"))
    if exp is None:
        for ev in obj.get("events") or []:
            if isinstance(ev, dict) and str(ev.get("eventAction", "")).lower() in {"expiration", "expires"}:
                exp = _parse_iso(ev.get("eventDate"))
                break
    statuses = [str(s).lower().replace(" ", "") for s in (obj.get("status") or [])]
    dnssec_obj = obj.get("secureDNS")
    if isinstance(dnssec_obj, dict):
        dnssec = bool(dnssec_obj.get("delegationSigned"))
    elif "dnssec_signed" in obj:
        dnssec = bool(obj["dnssec_signed"])
    else:
        dnssec = None
    return {"domain": name, "expires_at": exp, "statuses": statuses, "dnssec_signed": dnssec}


def audit_domains(
    items: list[dict[str, Any]],
    target: str,
    *,
    warn_days: int = 30,
    now: datetime | None = None,
) -> ToolReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    summaries: list[dict[str, Any]] = []

    for raw in items:
        if not isinstance(raw, dict):
            continue
        rec = _extract_domain_record(raw)
        dom = rec["domain"]
        exp = rec["expires_at"]
        days_left = (exp - ref_now).days if exp else None
        summaries.append({"domain": dom, "expires_at": exp.isoformat() if exp else None, "days_left": days_left, "dnssec_signed": rec["dnssec_signed"]})

        if exp is None:
            findings.append(Finding("DOMAIN-NO-EXPIRY", f"Domain '{dom}' lacks parseable expiry date", "info", "informational", dom, "Export did not contain expiration metadata.", "Confirm registrar renewal date manually.", "CWE-1059", "high"))
        elif days_left is not None and days_left < 0:
            findings.append(Finding("DOMAIN-EXPIRED", f"Domain '{dom}' expired {abs(days_left)} day(s) ago", "critical", "verified", dom, "Expired domain risks immediate hijacking or service outage.", "Renew domain immediately at the registrar.", "CWE-672", "high", evidence={"days_left": days_left}))
        elif days_left is not None and days_left <= warn_days:
            findings.append(Finding("DOMAIN-EXPIRING-SOON", f"Domain '{dom}' expires in {days_left} day(s)", "high" if days_left <= 7 else "medium", "verified", dom, f"Domain approaches expiration within {warn_days}-day threshold.", "Verify auto-renew and billing method at registrar.", "CWE-672", "high", evidence={"days_left": days_left}))

        st = rec["statuses"]
        if st and not any("transferprohibited" in s for s in st):
            findings.append(Finding("DOMAIN-NO-TRANSFER-LOCK", f"Domain '{dom}' lacks clientTransferProhibited registrar lock", "medium", "verified", dom, "Missing registrar transfer lock increases unauthorized domain-transfer risk.", "Enable registrar transfer lock (clientTransferProhibited).", "CWE-284", "high"))
        if rec["dnssec_signed"] is False:
            findings.append(Finding("DOMAIN-NO-DNSSEC", f"Domain '{dom}' is not DNSSEC-signed", "info", "informational", dom, "Unsigned DNS zones lack cryptographic authenticity against cache poisoning.", "Evaluate enabling DNSSEC at registrar and DNS provider.", "CWE-345", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"domains_checked": len(summaries), "domains": summaries, "pii_redacted": True},
        limitations=["Offline RDAP/WHOIS JSON analysis only; registrant vCard PII is never emitted."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Track domain expiry and lock status from exported RDAP/WHOIS JSON.")
    parser.add_argument("--input", required=True, help="RDAP/WHOIS JSON file (object or array).")
    parser.add_argument("--warn-days", type=int, default=30)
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
        data = json.loads(path.read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else [data]
        report = audit_domains(items, str(path), warn_days=args.warn_days)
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
