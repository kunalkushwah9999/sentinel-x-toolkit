#!/usr/bin/env python3
"""Offline IP/CIDR scope toolkit: collapse, subtract, intersect, and classify IPv4/IPv6 ranges.

Handy for verifying bug-bounty IP scope lists and carving out excluded ranges cleanly using
stdlib `ipaddress` (zero network calls!).

Usage example:
    python3 scripts/11_utilities/ip_cidr_toolkit.py \
        --include 203.0.113.0/24 203.0.114.0/24 --exclude 203.0.113.0/25 --check 203.0.113.200 --format json

Limitations & false-positive notes:
- Performs strict IPv4/IPv6 set algebra; IPv4 and IPv6 ranges are kept separate.
"""

from __future__ import annotations

import argparse
import ipaddress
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

TOOL_NAME = "ip_cidr_toolkit"
TOOL_VERSION = "0.1.0"
Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_nets(items: list[str]) -> list[Net]:
    nets: list[Net] = []
    for raw in items:
        s = raw.strip()
        if not s:
            continue
        nets.append(ipaddress.ip_network(s, strict=False))
    return nets


def _collapse_by_ver(nets: list[Net]) -> list[Net]:
    v4 = list(ipaddress.collapse_addresses([n for n in nets if isinstance(n, ipaddress.IPv4Network)]))
    v6 = list(ipaddress.collapse_addresses([n for n in nets if isinstance(n, ipaddress.IPv6Network)]))
    return [*v4, *v6]


def _subtract_nets(includes: list[Net], excludes: list[Net]) -> list[Net]:
    current = _collapse_by_ver(includes)
    for ex in _collapse_by_ver(excludes):
        next_list: list[Net] = []
        for net in current:
            if net.version != ex.version or not net.overlaps(ex):
                next_list.append(net)
            elif ex.supernet_of(net):
                continue
            elif net.supernet_of(ex):
                next_list.extend(net.address_exclude(ex))  # type: ignore[arg-type]
            else:
                next_list.append(net)
        current = _collapse_by_ver(next_list)
    return current


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    return "global"


def run_toolkit(includes_raw: list[str], excludes_raw: list[str], intersect_raw: list[str], checks_raw: list[str]) -> ToolReport:
    started = utc_now_iso()
    inc = _parse_nets(includes_raw)
    exc = _parse_nets(excludes_raw)
    effective = _subtract_nets(inc, exc)

    intersections: list[str] = []
    if intersect_raw:
        other = _parse_nets(intersect_raw)
        hits: list[Net] = []
        for a in effective:
            for b in other:
                if a.version == b.version and a.overlaps(b):
                    hits.append(b if a.supernet_of(b) else a)  # type: ignore[arg-type]
        intersections = [str(n) for n in _collapse_by_ver(hits)]

    check_results: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for raw_ip in checks_raw:
        ip = ipaddress.ip_address(raw_ip.strip())
        allowed = any(ip.version == n.version and ip in n for n in effective)
        cls = _classify_ip(ip)
        check_results.append({"ip": str(ip), "in_effective_scope": allowed, "classification": cls})
        if not allowed:
            findings.append(Finding("CIDR-IP-EXCLUDED-OR-OUT-OF-SCOPE", f"IP '{ip}' is NOT inside effective CIDR set", "medium", "verified", str(ip), "Candidate IP falls outside included ranges or inside an exclusion carve-out.", "Do not include this IP in active testing without updated scope approval.", "CWE-1059", "high", evidence={"classification": cls}))

    for n in effective:
        if n.prefixlen == 0:
            findings.append(Finding("CIDR-ALL-SPACE-WARNING", f"Effective range includes full internet '{n}'", "critical", "verified", str(n), "0.0.0.0/0 or ::/0 must never be used as an active testing scope.", "Replace with explicit narrow target ranges.", "CWE-1059", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=", ".join(includes_raw[:3]) or "cidr-set",
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "effective_cidrs": [str(n) for n in effective],
            "intersections": intersections,
            "checks": check_results,
            "total_ipv4_addresses": sum(n.num_addresses for n in effective if isinstance(n, ipaddress.IPv4Network)),
        },
        limitations=["Pure offline CIDR set algebra; zero network calls."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Collapse, subtract, intersect, and classify IP/CIDR ranges offline.")
    parser.add_argument("--include", nargs="+", required=True, help="Included IPs or CIDRs.")
    parser.add_argument("--exclude", nargs="*", default=[], help="Excluded IPs or CIDRs.")
    parser.add_argument("--intersect", nargs="*", default=[], help="Optional second CIDR set to intersect with.")
    parser.add_argument("--check", nargs="*", default=[], help="Optional IP addresses to test against effective set.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    try:
        report = run_toolkit(args.include, args.exclude, args.intersect, args.check)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid IP/CIDR: %s", exc)
        return EXIT_INPUT_ERROR
    except Exception as exc:
        logger.error("Error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
