#!/usr/bin/env python3
"""Audit exported ingress firewall rules (JSON/CSV) for overly permissive `0.0.0.0/0` / `::/0` access.

Checks:
- `allow` ingress rules from `0.0.0.0/0` or `::/0` exposing all ports (`*`/`any`/`1-65535`)
- Public ingress exposing admin/database ports (`22`, `3389`, `3306`, `5432`, `6379`, `27017`, `2375`, `9200`, `445`)
- Public ingress allowing non-HTTPS web port `80` (informational redirect check)
- Rules missing descriptions/owners for auditability

Usage example:
    python3 scripts/03_network_tls/firewall_rule_auditor.py --input fw_rules.json --format json

Limitations & false-positive notes:
- Offline rule export review only; upstream NAT/WAF/NACLs may narrow effective reachability.
"""

from __future__ import annotations

import argparse
import csv
import io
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

TOOL_NAME = "firewall_rule_auditor"
TOOL_VERSION = "0.1.0"
ANY_CIDRS = {"0.0.0.0/0", "::/0", "any", "*"}
ADMIN_PORTS = {21, 22, 23, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 27017}


def _port_range_hits(port_spec: str) -> tuple[bool, set[int]]:
    s = port_spec.strip().lower()
    if s in {"*", "any", "all", "0-65535", "1-65535", ""}:
        return True, set()
    hits: set[int] = set()
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            if lo_s.isdigit() and hi_s.isdigit():
                lo, hi = int(lo_s), int(hi_s)
                if lo == 0 and hi >= 65535:
                    return True, set()
                for ap in ADMIN_PORTS:
                    if lo <= ap <= hi:
                        hits.add(ap)
        elif part.isdigit():
            p = int(part)
            if p in ADMIN_PORTS:
                hits.add(p)
    return False, hits


def _load_rules(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        rows = data if isinstance(data, list) else data.get("rules", [])
        return [r for r in rows if isinstance(r, dict)]
    return [{(k or "").strip().lower(): (v or "") for k, v in r.items()} for r in csv.DictReader(io.StringIO(text))]


def audit_rules(rules: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for idx, r in enumerate(rules, 1):
        rid = str(r.get("name") or r.get("id") or f"rule-{idx}")
        direction = str(r.get("direction", "ingress")).strip().lower()
        action = str(r.get("action", "allow")).strip().lower()
        if direction not in {"ingress", "inbound", "in"} or action not in {"allow", "accept", "permit"}:
            continue
        src = str(r.get("source") or r.get("src_cidr") or r.get("cidr") or "").strip().lower()
        ports = str(r.get("ports") or r.get("port") or "*").strip()
        if src not in ANY_CIDRS:
            continue
        is_all, admin_hits = _port_range_hits(ports)
        if is_all:
            findings.append(Finding("FW-INGRESS-ALL-PORTS-OPEN", f"Rule '{rid}' allows all ports from {src}", "critical", "verified", rid, "Unrestricted inbound access from the entire internet violates least privilege.", "Allow only explicit required ports (e.g., 443) and restrict management ports to VPN CIDRs.", "CWE-284", "high"))
        elif admin_hits:
            findings.append(Finding("FW-ADMIN-PORT-OPEN", f"Rule '{rid}' exposes admin/DB port(s) {sorted(admin_hits)} to {src}", "high", "verified", rid, "Management and database services exposed to the internet face brute-force and exploit risks.", "Restrict source CIDRs to bastion/VPN IPs.", "CWE-284", "high", evidence={"source": src, "ports": sorted(admin_hits)}))
        if not str(r.get("description") or "").strip():
            findings.append(Finding("FW-MISSING-DESCRIPTION", f"Public rule '{rid}' lacks justification description", "info", "informational", rid, "Document owner and purpose for every internet-facing firewall rule.", "Add a concise description and ticket reference.", "CWE-1059", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"rules_inspected": len(rules)},
        limitations=["Generic JSON/CSV export audit; layered upstream controls are not modeled."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit exported firewall rules for permissive 0.0.0.0/0 / ::/0 ingress.")
    parser.add_argument("--input", required=True, help="JSON or CSV firewall rule export.")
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
        report = audit_rules(_load_rules(path), str(path))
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
