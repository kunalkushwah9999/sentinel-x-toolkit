#!/usr/bin/env python3
"""HCL-block-aware Terraform Security Group ingress auditor offline.

Parses `aws_security_group` inline `ingress {}` blocks, `aws_security_group_rule`
(`type = "ingress"`), and `aws_vpc_security_group_ingress_rule`. Detects:
- `0.0.0.0/0` and `::/0` open ingress on all ports/protocols (`-1` or `0-65535`).
- Open ingress on sensitive admin/database/cache ports (22, 3389, 5432, 3306,
  27017, 6379, 9200, 2375, 445, 1433, 1521).
- Missing rule `description` attributes.

Usage example:
    python3 scripts/07_cloud_infra/terraform_sg_auditor.py --input ./infra --format json

Limitations & false-positive notes:
- Static HCL parsing does not interpolate variable values (`var.allowed_cidrs`).
- Public HTTP/HTTPS ports (80/443) on load balancers are flagged only as `info`.
"""

from __future__ import annotations

import argparse
import re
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

TOOL_NAME = "terraform_sg_auditor"
TOOL_VERSION = "0.1.0"

RES_RE = re.compile(r'resource\s+"(aws_security_group|aws_security_group_rule|aws_vpc_security_group_ingress_rule)"\s+"([^"]+)"\s*\{')
INGRESS_RE = re.compile(r"\bingress\s*\{")

SENSITIVE_PORTS = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    2375: "Docker-TCP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def _read_block(text: str, open_end: int) -> tuple[str, int]:
    depth = 1
    idx = open_end
    while idx < len(text) and depth > 0:
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
        idx += 1
    return text[open_end : idx - 1], idx


def _parse_int(body: str, key: str) -> int | None:
    m = re.search(rf"\b{key}\s*=\s*(-?\d+)\b", body)
    return int(m.group(1)) if m else None


def _check_rule_body(body: str, label: str, findings: list[Finding]) -> None:
    has_ipv4_any = bool(re.search(r'"0\.0\.0\.0/0"', body))
    has_ipv6_any = bool(re.search(r'"::/0"', body))
    if not has_ipv4_any and not has_ipv6_any:
        return
    cidrs = [c for c, flag in (("0.0.0.0/0", has_ipv4_any), ("::/0", has_ipv6_any)) if flag]
    proto_m = re.search(r'\b(?:protocol|ip_protocol)\s*=\s*"([^"]+)"', body)
    proto = proto_m.group(1).lower() if proto_m else ""
    fp = _parse_int(body, "from_port")
    tp = _parse_int(body, "to_port")

    if "description" not in body:
        findings.append(
            Finding(
                rule_id="TF-SG-MISSING-DESC",
                title=f"World-open SG rule lacks description ({label})",
                severity="info",
                status="verified",
                target=label,
                description=f"Ingress from {cidrs} has no documented justification.",
                remediation="Add a `description` explaining the business owner and purpose of the rule.",
                confidence="high",
            )
        )

    if proto == "-1" or (fp == 0 and tp == 65535):
        findings.append(
            Finding(
                rule_id="TF-SG-OPEN-ALL-PORTS",
                title=f"Security Group allows ALL traffic from {cidrs}",
                severity="critical",
                status="verified",
                target=label,
                description=f"Unrestricted ingress (protocol={proto!r}, ports={fp}-{tp}) from {cidrs}.",
                remediation="Restrict source CIDRs and allow only specific required ports/protocols.",
                cwe="CWE-284",
                confidence="high",
            )
        )
        return

    if fp is not None and tp is not None:
        lo, hi = min(fp, tp), max(fp, tp)
        hits = [f"{p} ({svc})" for p, svc in sorted(SENSITIVE_PORTS.items()) if lo <= p <= hi]
        if hits:
            findings.append(
                Finding(
                    rule_id="TF-SG-OPEN-SENSITIVE-PORT",
                    title=f"Sensitive port(s) exposed to {cidrs}: {', '.join(hits[:4])}",
                    severity="high",
                    status="verified",
                    target=label,
                    description=f"Range {lo}-{hi} exposes admin/database service(s) {hits} to {cidrs}.",
                    remediation="Restrict ingress to corporate VPN/bastion CIDRs, SSM Session Manager, or private subnets.",
                    cwe="CWE-284",
                    confidence="high",
                )
            )
        elif hi - lo > 10:
            findings.append(
                Finding(
                    rule_id="TF-SG-WIDE-PORT-RANGE",
                    title=f"Wide port range ({lo}-{hi}) open to {cidrs}",
                    severity="medium",
                    status="potential",
                    target=label,
                    description="Large open port ranges increase exposed service surface.",
                    remediation="Narrow rule to the exact listening ports required.",
                    cwe="CWE-284",
                    confidence="high",
                )
            )
        elif lo in {80, 443} and hi in {80, 443}:
            findings.append(
                Finding(
                    rule_id="TF-SG-PUBLIC-WEB",
                    title=f"Public web port ({lo}) open to {cidrs}",
                    severity="info",
                    status="verified",
                    target=label,
                    description="Standard for internet-facing load balancers; confirm this SG is not attached directly to internal compute.",
                    remediation="Attach public web SGs only to edge ALBs/WAFs.",
                    confidence="high",
                    false_positive_notes="Expected on public edge load balancers.",
                )
            )


def audit_tf_sg(text: str, target: str) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    rules_checked = 0
    pos = 0
    while True:
        m = RES_RE.search(text, pos)
        if not m:
            break
        rtype, rname = m.group(1), m.group(2)
        body, end_pos = _read_block(text, m.end())
        pos = end_pos
        if rtype == "aws_security_group":
            in_pos = 0
            idx = 0
            while True:
                im = INGRESS_RE.search(body, in_pos)
                if not im:
                    break
                idx += 1
                rules_checked += 1
                ibody, iend = _read_block(body, im.end())
                _check_rule_body(ibody, f"{target} [aws_security_group.{rname} ingress#{idx}]", findings)
                in_pos = iend
        elif rtype == "aws_security_group_rule":
            if re.search(r'\btype\s*=\s*"ingress"', body):
                rules_checked += 1
                _check_rule_body(body, f"{target} [aws_security_group_rule.{rname}]", findings)
        elif rtype == "aws_vpc_security_group_ingress_rule":
            rules_checked += 1
            _check_rule_body(body, f"{target} [aws_vpc_security_group_ingress_rule.{rname}]", findings)
    return findings, rules_checked


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Terraform Security Group ingress rules offline.")
    parser.add_argument("--input", required=True, help="Terraform .tf file or directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    files = [target] if target.is_file() else sorted(target.rglob("*.tf"))
    if not files:
        logger.error("No .tf files found under %s", target)
        return EXIT_INPUT_ERROR

    try:
        all_findings: list[Finding] = []
        total_rules = 0
        for fp in files:
            f_list, cnt = audit_tf_sg(fp.read_text(encoding="utf-8"), str(fp))
            all_findings.extend(f_list)
            total_rules += cnt
        report = ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode="passive-offline",
            target=str(target),
            started_at=utc_now_iso(),
            finished_at=utc_now_iso(),
            findings=all_findings,
            metadata={"tf_files_scanned": len(files), "ingress_rules_checked": total_rules},
            limitations=[
                "Does not interpolate Terraform variables (`var.*`) or `for_each` dynamic ingress blocks.",
            ],
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
