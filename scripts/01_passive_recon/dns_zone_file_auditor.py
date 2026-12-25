#!/usr/bin/env python3
"""Audit BIND-style DNS zone files offline for hygiene and takeover-risk hints.

Usage example:
    python3 scripts/01_passive_recon/dns_zone_file_auditor.py --input example.zone --format json

Limitations & false-positive notes:
- Offline parser only; cannot verify whether external CNAME targets are
  currently registered or claimable (no live DNS queries).
- `$INCLUDE` directives are not followed for local safety.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "dns_zone_file_auditor"
TOOL_VERSION = "0.1.0"

CLOUD_TAKEOVER_SUFFIXES = (
    ".github.io",
    ".azurewebsites.net",
    ".cloudfront.net",
    ".s3.amazonaws.com",
    ".herokuapp.com",
    ".netlify.app",
    ".vercel.app",
    ".pages.dev",
)
RFC1918_RE = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[0-1])\.|127\.)")
RECORD_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SRV", "PTR", "SOA"}


def parse_zone_lines(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    origin = ""
    last_name = "@"
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.split(";", 1)[0].strip()
        if not line or line.startswith("(") or line.startswith(")"):
            continue
        if line.upper().startswith("$ORIGIN"):
            parts = line.split()
            if len(parts) >= 2:
                origin = parts[1].rstrip(".")
            continue
        if line.startswith("$"):
            continue

        tokens = line.split()
        idx = 0
        if raw[0].isspace():
            name = last_name
        else:
            name = tokens[0]
            last_name = name
            idx = 1

        ttl: int | None = None
        if idx < len(tokens) and tokens[idx].isdigit():
            ttl = int(tokens[idx])
            idx += 1
        if idx < len(tokens) and tokens[idx].upper() in {"IN", "CH", "HS"}:
            idx += 1
        if idx < len(tokens) and tokens[idx].isdigit() and ttl is None:
            ttl = int(tokens[idx])
            idx += 1
        if idx >= len(tokens):
            continue
        rtype = tokens[idx].upper()
        if rtype not in RECORD_TYPES:
            continue
        rdata = " ".join(tokens[idx + 1 :]).strip()
        records.append({"line": line_no, "name": name, "ttl": ttl, "type": rtype, "rdata": rdata, "origin": origin})
    return records


def audit_zone(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    records = parse_zone_lines(text)
    findings: list[Finding] = []
    types_present = {r["type"] for r in records}
    cname_names: dict[str, int] = {}
    has_caa = "CAA" in types_present

    for rec in records:
        loc = f"{target}:{rec['line']}"
        name = rec["name"]
        rtype = rec["type"]
        rdata = rec["rdata"]
        ttl = rec["ttl"]

        if "*" in name:
            findings.append(
                Finding(
                    rule_id="DNS-WILDCARD-RECORD",
                    title=f"Wildcard {rtype} record defined ({name})",
                    severity="low",
                    status="verified",
                    target=loc,
                    description="Wildcard DNS entries can mask misrouted subdomains and complicate takeover monitoring.",
                    remediation="Replace wildcards with explicit host records where practical.",
                    cwe="CWE-16",
                    confidence="high",
                    false_positive_notes="Intentional for multi-tenant SaaS wildcard routing.",
                )
            )

        if rtype == "CNAME":
            cname_names[name.lower()] = cname_names.get(name.lower(), 0) + 1
            cleaned_target = rdata.rstrip(".").lower()
            if any(cleaned_target.endswith(suf) for suf in CLOUD_TAKEOVER_SUFFIXES):
                findings.append(
                    Finding(
                        rule_id="DNS-CLOUD-CNAME-REVIEW",
                        title=f"Cloud-hosted CNAME target warrants ownership verification ({name})",
                        severity="medium",
                        status="potential",
                        target=loc,
                        description=f"CNAME `{name}` points to `{cleaned_target}`; verify the backing cloud resource is actively owned.",
                        remediation="Remove stale CNAMEs promptly when decommissioning cloud services to avoid dangling records.",
                        cwe="CWE-284",
                        confidence="low",
                        evidence={"cname_target": cleaned_target},
                        false_positive_notes="Active cloud deployments commonly point CNAMEs to these domains.",
                    )
                )

        if rtype == "A" and RFC1918_RE.match(rdata):
            findings.append(
                Finding(
                    rule_id="DNS-INTERNAL-IP-RECORD",
                    title=f"Private/loopback IP exposed in zone file ({name} -> {rdata})",
                    severity="info",
                    status="potential",
                    target=loc,
                    description="Public DNS zones should avoid leaking RFC1918/internal addressing.",
                    remediation="Move internal host records to split-horizon/private DNS zones.",
                    cwe="CWE-200",
                    confidence="medium",
                    false_positive_notes="Expected if this file is an internal corporate zone.",
                )
            )

        if ttl is not None and ttl < 60:
            findings.append(
                Finding(
                    rule_id="DNS-VERY-LOW-TTL",
                    title=f"Very low DNS TTL ({ttl}s) on {name} {rtype}",
                    severity="info",
                    status="verified",
                    target=loc,
                    description="Sub-60s TTLs increase resolver load and lookup latency.",
                    remediation="Raise steady-state TTLs (e.g., 300-3600s) outside planned migrations.",
                    confidence="high",
                )
            )

        if rtype == "TXT" and any(k in rdata.lower() for k in ("password=", "secret=", "api_key=", "token=")):
            findings.append(
                Finding(
                    rule_id="DNS-SENSITIVE-TXT-HINT",
                    title=f"TXT record on {name} contains secret-like key name",
                    severity="high",
                    status="potential",
                    target=loc,
                    description="Public TXT records are globally readable (value intentionally redacted).",
                    remediation="Remove any sensitive tokens from DNS TXT records and rotate if exposed.",
                    cwe="CWE-200",
                    confidence="medium",
                )
            )

    for cname_host, count in cname_names.items():
        if count > 1:
            findings.append(
                Finding(
                    rule_id="DNS-DUPLICATE-CNAME",
                    title=f"Duplicate CNAME records for '{cname_host}' ({count})",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="Multiple CNAME records for the same owner violate RFC 1034.",
                    remediation="Keep only one canonical target per CNAME owner.",
                    cwe="CWE-16",
                    confidence="high",
                )
            )

    if records and not has_caa:
        findings.append(
            Finding(
                rule_id="DNS-NO-CAA",
                title="Zone file defines no CAA records",
                severity="info",
                status="potential",
                target=target,
                description="CAA records restrict which Certificate Authorities may issue TLS certificates for the domain.",
                remediation="Publish `CAA 0 issue \"<approved-ca>\"` records.",
                cwe="CWE-295",
                confidence="medium",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"record_count": len(records), "record_types": sorted(types_present)},
        limitations=[
            "Does not perform live DNS resolution to verify dangling targets.",
            "Does not follow `$INCLUDE` directives.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit BIND-style DNS zone files offline.")
    parser.add_argument("--input", required=True, help="Path to DNS zone file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Zone file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_zone(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
