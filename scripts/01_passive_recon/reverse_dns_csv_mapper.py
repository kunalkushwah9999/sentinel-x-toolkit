#!/usr/bin/env python3
"""Correlate exported PTR/IP CSV records to flag missing, mismatched, or stale naming offline.

CSV columns: `ip,ptr` (optional `expected_domain` or `forward_host`).

Usage example:
    python3 scripts/01_passive_recon/reverse_dns_csv_mapper.py \
        --input ptr_export.csv --expected-domain example.test --format json

Limitations & false-positive notes:
- Cloud load balancers and shared CDNs legitimately return provider PTR names unrelated to your domain.
"""

from __future__ import annotations

import argparse
import csv
import io
import re
import sys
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

TOOL_NAME = "reverse_dns_csv_mapper"
TOOL_VERSION = "0.1.0"
STALE_RE = re.compile(r"\b(?:old|legacy|deprecated|decomm?|staging|stage|dev|test|temp|tmp|backup)\b", re.I)


def audit_ptr_rows(rows: list[dict[str, str]], expected_domains: set[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    seen_ptr: dict[str, list[str]] = {}

    for row in rows:
        ip = (row.get("ip") or "").strip()
        ptr = (row.get("ptr") or "").strip().lower().rstrip(".")
        fwd = (row.get("forward_host") or "").strip().lower().rstrip(".")
        if not ip:
            continue
        if not ptr:
            findings.append(Finding("RDNS-MISSING-PTR", f"IP '{ip}' has empty PTR record", "info", "informational", ip, "Missing reverse DNS complicates mail deliverability and asset attribution.", "Assign accurate PTR records for static mail/edge IPs.", "CWE-1059", "high"))
            continue
        seen_ptr.setdefault(ptr, []).append(ip)
        if fwd and ptr != fwd:
            findings.append(Finding("RDNS-FWD-REV-MISMATCH", f"PTR mismatch for '{ip}': PTR='{ptr}' vs forward='{fwd}'", "low", "verified", ip, "Forward-confirmed reverse DNS mismatch may break mail trust or reflect stale DNS.", "Reconcile A/AAAA and PTR records.", "CWE-297", "medium", evidence={"ptr": ptr, "forward": fwd}))
        if expected_domains and not any(ptr == d or ptr.endswith("." + d) for d in expected_domains):
            findings.append(Finding("RDNS-UNEXPECTED-DOMAIN", f"PTR '{ptr}' for '{ip}' outside expected domain(s)", "info", "informational", ip, "PTR points to an external domain (common for CDNs/cloud NATs; verify ownership).", "Confirm asset belongs to approved scope before any testing.", "CWE-200", "medium", evidence={"ptr": ptr}))
        if STALE_RE.search(ptr.replace(".", " ").replace("-", " ")):
            findings.append(Finding("RDNS-STALE-NAME-HINT", f"PTR '{ptr}' contains non-prod/stale label", "low", "potential", ip, "Naming suggests staging/legacy/decommissioned host; confirm exposure and ownership.", "Audit whether IP/host should remain publicly reachable.", "CWE-200", "low", evidence={"ptr": ptr}))

    for ptr, ips in sorted(seen_ptr.items()):
        if len(ips) > 1:
            findings.append(Finding("RDNS-DUPLICATE-PTR", f"PTR '{ptr}' mapped to {len(ips)} distinct IPs", "info", "informational", ptr, "Shared PTR across multiple IPs can complicate attribution and incident triage.", "Assign unique PTR names where dedicated hosts exist.", "CWE-1059", "high", evidence={"ip_count": len(ips), "sample_ips": ips[:10]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"rows_processed": len(rows), "unique_ptrs": len(seen_ptr)},
        limitations=["Offline CSV analysis only; zero reverse-DNS lookups executed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze exported IP/PTR reverse-DNS CSV files offline.")
    parser.add_argument("--input", required=True, help="CSV file with ip,ptr[,forward_host] columns.")
    parser.add_argument("--expected-domain", action="append", default=[], help="Expected domain suffix (repeatable).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input CSV not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        reader = csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))
        rows = [{(k or "").strip().lower(): (v or "") for k, v in r.items()} for r in reader]
        exp = {d.strip().lower().lstrip(".") for d in args.expected_domain if d.strip()}
        report = audit_ptr_rows(rows, exp, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
