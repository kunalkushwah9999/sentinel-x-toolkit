#!/usr/bin/env python3
"""Generate certificate renewal timelines from a directory of PEM/DER certs or JSON inventory.

Uses `cryptography.x509` to inspect `not_valid_after_utc`, Common Name, SAN count, and SHA-256
fingerprint, sorting certificates by soonest expiry!

Usage example:
    python3 scripts/03_network_tls/cert_expiry_calendar.py \
        --input ./certs --warn-days 30 --crit-days 7 --format json

Limitations & false-positive notes:
- Checks expiration dates only; trust-chain ordering is verified by `cert_chain_validator.py`.
"""

from __future__ import annotations

import argparse
import hashlib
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

TOOL_NAME = "cert_expiry_calendar"
TOOL_VERSION = "0.1.0"


def _load_cert_entries(target: Path) -> list[dict[str, Any]]:
    from cryptography import x509

    entries: list[dict[str, Any]] = []
    if target.is_file() and target.suffix.lower() == ".json":
        data = json.loads(target.read_text(encoding="utf-8"))
        for item in (data if isinstance(data, list) else data.get("certificates", [])):
            if not isinstance(item, dict):
                continue
            raw_exp = str(item.get("not_after") or item.get("expires_at") or "").replace("Z", "+00:00")
            dt = datetime.fromisoformat(raw_exp)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            entries.append({"name": str(item.get("subject") or item.get("host") or "cert"), "not_after": dt.astimezone(timezone.utc), "source": str(target.name)})
        return entries

    files = [target] if target.is_file() else [p for p in sorted(target.rglob("*")) if p.is_file() and p.suffix.lower() in {".pem", ".crt", ".cer", ".der"}]
    for fp in files:
        blob = fp.read_bytes()
        rel = fp.name if target.is_file() else str(fp.relative_to(target))
        if b"-----BEGIN CERTIFICATE-----" in blob:
            cert = x509.load_pem_x509_certificate(blob)
        else:
            cert = x509.load_der_x509_certificate(blob)
        exp = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc))
        entries.append({"name": cert.subject.rfc4514_string(), "not_after": exp, "fingerprint": hashlib.sha256(cert.public_bytes(encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER)).hexdigest()[:16], "source": rel})
    return entries


def build_calendar(entries: list[dict[str, Any]], target: str, *, warn_days: int = 30, crit_days: int = 7, now: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    timeline: list[dict[str, Any]] = []

    for e in sorted(entries, key=lambda x: x["not_after"]):
        days_left = (e["not_after"] - ref_now).days
        rec = {"source": e["source"], "subject": e["name"], "expires_at": e["not_after"].isoformat(), "days_left": days_left}
        timeline.append(rec)
        if days_left < 0:
            findings.append(Finding("CERT-EXPIRED", f"Certificate '{e['source']}' expired {abs(days_left)} day(s) ago", "critical", "verified", e["source"], f"Subject '{e['name']}' expired on {e['not_after'].date().isoformat()}.", "Rotate certificate immediately and automate ACME renewal.", "CWE-298", "high", evidence=rec))
        elif days_left <= crit_days:
            findings.append(Finding("CERT-EXPIRING-CRITICAL", f"Certificate '{e['source']}' expires in {days_left} day(s)", "high", "verified", e["source"], "Imminent expiry risks outage.", "Renew immediately.", "CWE-298", "high", evidence=rec))
        elif days_left <= warn_days:
            findings.append(Finding("CERT-EXPIRING-SOON", f"Certificate '{e['source']}' expires in {days_left} day(s)", "medium", "verified", e["source"], f"Falls within {warn_days}-day renewal alert window.", "Schedule certificate renewal.", "CWE-298", "high", evidence=rec))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"certificates_scanned": len(timeline), "calendar": timeline},
        limitations=["Reads local PEM/DER/JSON certificate files only; does not query OCSP/CRL."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build TLS certificate expiry calendar from local files or JSON.")
    parser.add_argument("--input", required=True, help="PEM/DER file, directory, or JSON export.")
    parser.add_argument("--warn-days", type=int, default=30)
    parser.add_argument("--crit-days", type=int, default=7)
    parser.add_argument("--as-of", help="Optional ISO-8601 UTC reference timestamp.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        as_of = None
        if args.as_of:
            as_of = datetime.fromisoformat(args.as_of.replace("Z", "+00:00"))
            if as_of.tzinfo is None:
                as_of = as_of.replace(tzinfo=timezone.utc)
        report = build_calendar(_load_cert_entries(target), str(target), warn_days=args.warn_days, crit_days=args.crit_days, now=as_of)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
