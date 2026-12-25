#!/usr/bin/env python3
"""Detect overlaps, shadowed exclusions, and conflicting rules across multiple scope JSON files.

Critical safety utility for multi-program bug-bounty or enterprise assessments:
- Flags domains/IPs/CIDRs approved in **multiple** scope policies (duplicate-program risk!)
- Flags **conflicts** where an asset is approved in Policy A yet explicitly excluded in Policy B
- Flags **self-shadowed** entries where a domain/IP appears in both `approved_*` and `excluded_*`
- Flags overlapping CIDR ranges (`overlaps()`) across policies

Usage example:
    python3 scripts/01_passive_recon/scope_overlap_detector.py \
        --scopes program_a.json program_b.json --format json --fail-on-findings

Limitations & false-positive notes:
- Compares supplied policy files offline; does not verify written authorization itself.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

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
from sentinelx_core.scope import ScopeConfig, ScopeConfigError

TOOL_NAME = "scope_overlap_detector"
TOOL_VERSION = "0.1.0"


def _domain_overlaps(a: str, b: str) -> bool:
    al, bl = a.lower().rstrip("."), b.lower().rstrip(".")
    if al == bl:
        return True
    if al.startswith("*.") and bl.endswith("." + al[2:]):
        return True
    if bl.startswith("*.") and al.endswith("." + bl[2:]):
        return True
    return False


def detect_overlaps(policies: list[tuple[str, ScopeConfig]]) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    # 1. Self-shadowing within a single policy
    for name, cfg in policies:
        for dom in cfg.approved_domains:
            for ex in cfg.excluded_domains:
                if dom.lower() == ex.lower():
                    findings.append(Finding("SCOPE-SELF-CONTRADICTION", f"Policy '{name}' both approves and excludes '{dom}'", "high", "verified", name, "Ambiguous scope entry creates risk of unauthorized testing.", "Remove the conflicting entry from approved_domains or clarify exclusion.", "CWE-1059", "high", evidence={"domain": dom}))
                elif dom.startswith("*.") and ex.endswith("." + dom[2:]):
                    findings.append(Finding("SCOPE-WILDCARD-CARVEOUT", f"Policy '{name}' excludes '{ex}' under approved wildcard '{dom}'", "info", "informational", name, "Verify every tool respects excluded_domains before active checks.", "Keep exclusions synchronized across tooling.", "CWE-1059", "high", evidence={"approved": dom, "excluded": ex}))

    # 2. Cross-policy comparisons
    for i in range(len(policies)):
        n1, p1 = policies[i]
        for j in range(i + 1, len(policies)):
            n2, p2 = policies[j]
            for d1 in p1.approved_domains:
                for d2 in p2.approved_domains:
                    if _domain_overlaps(d1, d2):
                        findings.append(Finding("SCOPE-CROSS-DOMAIN-OVERLAP", f"Domain overlap between '{n1}' ({d1}) and '{n2}' ({d2})", "medium", "verified", f"{n1} <-> {n2}", "Overlapping scopes across engagements risk crossing testing windows, rate limits, or rules of engagement.", "Assign ownership to a single policy or coordinate windows.", "CWE-1059", "high", evidence={"policy_a": d1, "policy_b": d2}))
                for ex2 in p2.excluded_domains:
                    if _domain_overlaps(d1, ex2):
                        findings.append(Finding("SCOPE-APPROVED-VS-EXCLUDED", f"'{d1}' approved in '{n1}' conflicts with exclusion '{ex2}' in '{n2}'", "high", "verified", f"{n1} <-> {n2}", "An asset permitted in one scope file is explicitly off-limits in another.", "Halt active testing until program owner confirms authoritative scope.", "CWE-1059", "high", evidence={"approved_in": n1, "excluded_in": n2, "entry": d1, "exclusion": ex2}))
            for ex1 in p1.excluded_domains:
                for d2 in p2.approved_domains:
                    if _domain_overlaps(d2, ex1):
                        findings.append(Finding("SCOPE-APPROVED-VS-EXCLUDED", f"'{d2}' approved in '{n2}' conflicts with exclusion '{ex1}' in '{n1}'", "high", "verified", f"{n2} <-> {n1}", "An asset permitted in one scope file is explicitly off-limits in another.", "Halt active testing until program owner confirms authoritative scope.", "CWE-1059", "high", evidence={"approved_in": n2, "excluded_in": n1, "entry": d2, "exclusion": ex1}))

            # Overlapping IPs / CIDRs
            nets1 = [ipaddress.ip_network(x, strict=False) for x in (*p1.approved_ips, *p1.approved_cidrs)]
            nets2 = [ipaddress.ip_network(x, strict=False) for x in (*p2.approved_ips, *p2.approved_cidrs)]
            for c1 in nets1:
                for c2 in nets2:
                    if c1.version == c2.version and c1.overlaps(c2):
                        findings.append(Finding("SCOPE-IP-CIDR-OVERLAP", f"IP/CIDR overlap between '{n1}' ({c1}) and '{n2}' ({c2})", "medium", "verified", f"{n1} <-> {n2}", "Overlapping IP allocations risk duplicate testing or rate-limit collisions.", "Deduplicate IP/CIDR ownership across scope files.", "CWE-1059", "high", evidence={"cidr_a": str(c1), "cidr_b": str(c2)}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=", ".join(n for n, _ in policies),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"policies_compared": len(policies)},
        limitations=["Compares scope files statically; does not validate external program authorization."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect overlaps and conflicts across multiple scope.json files.")
    parser.add_argument("--scopes", nargs="+", required=True, help="Two or more scope JSON paths.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    if len(args.scopes) < 2:
        logger.error("Provide at least two scope files to compare.")
        return EXIT_INPUT_ERROR
    try:
        policies = [(Path(p).name, ScopeConfig.from_file(p)) for p in args.scopes]
        report = detect_overlaps(policies)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (FileNotFoundError, ScopeConfigError, json.JSONDecodeError, ValueError) as exc:
        logger.error("Invalid scope input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
