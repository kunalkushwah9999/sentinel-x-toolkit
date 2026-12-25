#!/usr/bin/env python3
"""Map SENTINEL-X findings to OWASP API Security Top 10 (2023) categories offline.

Aggregates findings across `API1:2023` through `API10:2023` using rule-ID prefixes
and CWE fallback mappings, flagging unmapped findings explicitly and printing per-
category counts and highest severity.

Usage example:
    python3 scripts/10_intel_cwe_risk/owasp_api_top10_mapper.py \
        --input deduped.json --format json

Limitations & false-positive notes:
- Rule/CWE mapping is heuristic; review `API6` (sensitive business flows) and
  `API10` (unsafe third-party API consumption) manually because static checks
  rarely capture business-logic context.
"""

from __future__ import annotations

import argparse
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
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "owasp_api_top10_mapper"
TOOL_VERSION = "0.1.0"

API_TOP10_META: dict[str, dict[str, str]] = {
    "API1:2023": {"name": "Broken Object Level Authorization", "url": "https://api-security.owasp.org/editions/2023/en/01-api1-broken-object-level-authorization/"},
    "API2:2023": {"name": "Broken Authentication", "url": "https://api-security.owasp.org/editions/2023/en/02-api2-broken-authentication/"},
    "API3:2023": {"name": "Broken Object Property Level Authorization", "url": "https://api-security.owasp.org/editions/2023/en/03-api3-broken-object-property-level-authorization/"},
    "API4:2023": {"name": "Unrestricted Resource Consumption", "url": "https://api-security.owasp.org/editions/2023/en/04-api4-unrestricted-resource-consumption/"},
    "API5:2023": {"name": "Broken Function Level Authorization", "url": "https://api-security.owasp.org/editions/2023/en/05-api5-broken-function-level-authorization/"},
    "API6:2023": {"name": "Unrestricted Access to Sensitive Business Flows", "url": "https://api-security.owasp.org/editions/2023/en/06-api6-unrestricted-access-to-sensitive-business-flows/"},
    "API7:2023": {"name": "Server Side Request Forgery", "url": "https://api-security.owasp.org/editions/2023/en/07-api7-server-side-request-forgery/"},
    "API8:2023": {"name": "Security Misconfiguration", "url": "https://api-security.owasp.org/editions/2023/en/08-api8-security-misconfiguration/"},
    "API9:2023": {"name": "Improper Inventory Management", "url": "https://api-security.owasp.org/editions/2023/en/09-api9-improper-inventory-management/"},
    "API10:2023": {"name": "Unsafe Consumption of APIs", "url": "https://api-security.owasp.org/editions/2023/en/10-api10-unsafe-consumption-of-apis/"},
}

RULE_PREFIX_MAP: tuple[tuple[str, str], ...] = (
    ("BOLA-", "API1:2023"),
    ("API-MASS-ASSIGN", "API3:2023"),
    ("API-ADDITIONAL-PROPERTIES", "API3:2023"),
    ("API-SENSITIVE-RESPONSE", "API3:2023"),
    ("API-NO-RATE-LIMIT", "API4:2023"),
    ("APIDIFF-429-REMOVED", "API4:2023"),
    ("GQL-UNBOUNDED-LIST", "API4:2023"),
    ("API-ADMIN-NO-AUTH", "API5:2023"),
    ("GQL-MUTATION-NO-AUTH", "API5:2023"),
    ("API-OP-NO-AUTH", "API2:2023"),
    ("API-NO-SECURITY-SCHEMES", "API2:2023"),
    ("API-BASIC-AUTH", "API2:2023"),
    ("API-KEY-IN-QUERY", "API2:2023"),
    ("APIDIFF-AUTH-REMOVED", "API2:2023"),
    ("APIDIFF-NEW-UNAUTH", "API2:2023"),
    ("JWT-", "API2:2023"),
    ("JWKS-", "API2:2023"),
    ("OAUTH-", "API2:2023"),
    ("WEBHOOK-CALLBACK-HTTP", "API10:2023"),
    ("WEBHOOK-", "API10:2023"),
    ("API-DEPRECATED", "API9:2023"),
    ("API-NO-PATH-VERSIONING", "API9:2023"),
    ("API-HTTP-SERVER", "API8:2023"),
    ("CORS-", "API8:2023"),
    ("HDR-", "API8:2023"),
    ("CSP-", "API8:2023"),
)

CWE_MAP: dict[str, str] = {
    "CWE-639": "API1:2023",
    "CWE-287": "API2:2023",
    "CWE-306": "API2:2023",
    "CWE-347": "API2:2023",
    "CWE-598": "API2:2023",
    "CWE-613": "API2:2023",
    "CWE-915": "API3:2023",
    "CWE-770": "API4:2023",
    "CWE-409": "API4:2023",
    "CWE-862": "API5:2023",
    "CWE-918": "API7:2023",
    "CWE-16": "API8:2023",
    "CWE-319": "API8:2023",
    "CWE-693": "API8:2023",
    "CWE-942": "API8:2023",
    "CWE-1059": "API9:2023",
    "CWE-345": "API10:2023",
}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def classify_finding(item: dict[str, Any]) -> str | None:
    rule = str(item.get("rule_id", "")).upper()
    for prefix, cat in RULE_PREFIX_MAP:
        if rule.startswith(prefix):
            return cat
    cwe = str(item.get("cwe") or "").upper()
    return CWE_MAP.get(cwe)


def map_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    buckets: dict[str, list[dict[str, Any]]] = {k: [] for k in API_TOP10_META}
    unmapped: list[dict[str, Any]] = []

    for f in findings:
        if not isinstance(f, dict):
            continue
        cat = classify_finding(f)
        if cat:
            buckets[cat].append(f)
        else:
            unmapped.append(f)

    summary_rows: list[dict[str, Any]] = []
    for cat, meta in API_TOP10_META.items():
        items = buckets[cat]
        max_sev = (
            max((str(i.get("severity", "info")).lower() for i in items), key=lambda s: SEV_RANK.get(s, 0))
            if items
            else None
        )
        summary_rows.append(
            {
                "category": cat,
                "name": meta["name"],
                "url": meta["url"],
                "finding_count": len(items),
                "max_severity": max_sev,
                "sample_rules": sorted({str(i.get("rule_id", "")) for i in items})[:5],
            }
        )

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": utc_now_iso(),
        "total_input_findings": len(findings),
        "mapped_count": len(findings) - len(unmapped),
        "unmapped_count": len(unmapped),
        "categories": summary_rows,
        "unmapped_rules": sorted({str(i.get("rule_id", "")) for i in unmapped}),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Roll up findings by OWASP API Security Top 10 (2023).")
    parser.add_argument("--input", required=True, help="JSON report file containing a 'findings' array.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="Optional output file path.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        findings = data.get("findings") if isinstance(data, dict) else data
        if not isinstance(findings, list):
            raise ValueError("Input JSON must be a list or contain a 'findings' array.")
        payload = map_findings(findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Mapped: {payload['mapped_count']}/{payload['total_input_findings']} (unmapped: {payload['unmapped_count']})",
        ]
        for row in payload["categories"]:
            if row["finding_count"]:
                lines.append(f"  - {row['category']} {row['name']}: {row['finding_count']} (max={row['max_severity']})")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
