#!/usr/bin/env python3
"""Classify IP inventories offline against exported ASN/prefix CSV mappings (longest-prefix match).

Prevents accidentally expanding bug-bounty testing onto third-party CDN, SaaS, or ISP IP space!
Mapping CSV columns: `prefix,asn,org` (optional `owner_type`: `first_party`/`third_party`/`cdn`).

Usage example:
    python3 scripts/01_passive_recon/asn_prefix_classifier.py \
        --ips ips.txt --asn-map asn_prefixes.csv --expected-asn AS64500 --format json

Limitations & false-positive notes:
- Offline longest-prefix lookup only; BGP announcements change over time.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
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

TOOL_NAME = "asn_prefix_classifier"
TOOL_VERSION = "0.1.0"


def _load_asn_map(path: Path) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str]]:
    entries: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str]] = []
    reader = csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))
    for row in reader:
        raw_p = (row.get("prefix") or row.get("cidr") or "").strip()
        if not raw_p:
            continue
        net = ipaddress.ip_network(raw_p, strict=False)
        asn = (row.get("asn") or "").strip().upper()
        org = (row.get("org") or row.get("organization") or "").strip()
        entries.append((net, asn, org))
    entries.sort(key=lambda item: item[0].prefixlen, reverse=True)
    return entries


def _load_ips(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        return [str(x).strip() for x in (data if isinstance(data, list) else data.get("ips", []))]
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def classify_ips(
    raw_ips: list[str],
    asn_map: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str]],
    expected_asns: set[str],
    target: str,
) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    records: list[dict[str, Any]] = []
    invalid_count = 0

    for raw in raw_ips:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            invalid_count += 1
            continue
        match = next(((net, asn, org) for net, asn, org in asn_map if ip.version == net.version and ip in net), None)
        if match is None:
            if ip.is_loopback or ip.is_link_local or ip.is_private:
                records.append({"ip": str(ip), "classification": "non_routable", "asn": None, "org": None})
            else:
                records.append({"ip": str(ip), "classification": "unmapped", "asn": None, "org": None})
                findings.append(Finding("ASN-UNMAPPED-IP", f"IP '{ip}' does not match any exported ASN prefix", "info", "informational", str(ip), "Unmapped IP ownership must be confirmed before placing in active scope.", "Enrich ASN mapping CSV and verify asset ownership.", "CWE-200", "high"))
            continue
        net, asn, org = match
        in_expected = (not expected_asns) or (asn in expected_asns)
        records.append({"ip": str(ip), "prefix": str(net), "asn": asn, "org": org, "matches_expected_asn": in_expected})
        if not in_expected:
            findings.append(Finding("ASN-THIRD-PARTY-IP", f"IP '{ip}' belongs to unexpected ASN {asn} ({org})", "medium", "verified", str(ip), "IP falls outside expected first-party ASNs (likely CDN, cloud, or third-party host — do NOT expand scope!).", "Confirm written authorization or exclude third-party hosted IPs from active testing.", "CWE-200", "high", evidence={"asn": asn, "org": org, "prefix": str(net)}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"ips_processed": len(records), "invalid_entries": invalid_count, "prefix_rules": len(asn_map), "results": records},
        limitations=["Offline longest-prefix match only; zero network or WHOIS queries performed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Classify IP inventories offline against exported ASN/prefix CSV.")
    parser.add_argument("--ips", required=True, help="TXT or JSON file of IP addresses.")
    parser.add_argument("--asn-map", required=True, help="CSV with prefix,asn,org columns.")
    parser.add_argument("--expected-asn", action="append", default=[], help="Expected first-party ASN (e.g., AS64500).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    ip_path, map_path = Path(args.ips), Path(args.asn_map)
    if not ip_path.is_file() or not map_path.is_file():
        logger.error("Both --ips and --asn-map must exist.")
        return EXIT_INPUT_ERROR
    try:
        expected = {a.strip().upper() if a.strip().upper().startswith("AS") else f"AS{a.strip()}" for a in args.expected_asn if a.strip()}
        report = classify_ips(_load_ips(ip_path), _load_asn_map(map_path), expected, str(ip_path))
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
