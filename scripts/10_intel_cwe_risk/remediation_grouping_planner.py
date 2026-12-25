#!/usr/bin/env python3
"""Cluster findings by root-cause remediation workstream (e.g., proxy header, dependency bump).

Turns long scanner outputs into prioritized engineering fix bundles sorted by highest severity
and finding count impacted per fix!

Usage example:
    python3 scripts/10_intel_cwe_risk/remediation_grouping_planner.py --input report.json --format json

Limitations & false-positive notes:
- Heuristic grouping via rule_id/CWE/remediation text; refine team ownership during triage.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "remediation_grouping_planner"
TOOL_VERSION = "0.1.0"
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

WORKSTREAMS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("edge_proxy_headers", "Platform / Reverse Proxy", ("HDR-", "NGX-", "APACHE-", "CSP-", "CORS-", "BANNER-", "TECH-", "HSTS-", "META-")),
    ("tls_pki_hardening", "Infrastructure / TLS", ("TLS-", "CERT-", "OSSL-", "MTLS-", "ALPN-", "H2-", "CAA-", "DKIM-")),
    ("dependency_supply_chain", "Dependencies & Build", ("OSV-", "EPSS-", "NPM-LOCK-", "NPM-HOOK-", "LOCKDIFF-", "TYPOSQUAT-", "LIC-", "SPDX-")),
    ("secrets_and_redaction", "Secrets Hygiene & Rotation", ("SECRET-", "PWHASH-STATIC", "BASICAUTH-HARD", "POSTMAN-HARD", "POSTMAN-LITERAL", "HAR-DATA-", "FIXTURE-", "GITIGNORE-", "APIKEY-INVENTORY")),
    ("auth_session_access", "Identity & AuthZ Engineering", ("MFA-", "WEBAUTHN-", "RBAC-", "ABAC-", "SESSION-", "TTL-", "CSRF-", "JWT-", "OAUTH-", "OIDC-", "APIKEY-")),
    ("api_contract_hardening", "API / Backend Engineering", ("API-", "GQL-", "JSGQL-", "GRPC-", "GW-", "PAGE-", "UPLOAD-", "DEP-")),
    ("app_code_fixes", "Application Code Remediation", ("PY-", "SQL-", "CMD-", "XXE-", "DESER-", "CRYPTO-", "LOG-", "JSPP-", "JS-REDIRECT-", "DBG-", "HC-", "WS-")),
)


def _classify_stream(f: dict[str, Any]) -> tuple[str, str]:
    rid = str(f.get("rule_id", "")).upper()
    for key, owner, prefixes in WORKSTREAMS:
        if rid.startswith(prefixes):
            return key, owner
    return "general_triage", "Security Triage"


def plan_groups(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    raw = data.get("findings")
    if not isinstance(raw, list):
        raise ValueError("Input JSON must contain a 'findings' array.")

    groups: dict[str, dict[str, Any]] = {}
    for f in raw:
        if not isinstance(f, dict):
            continue
        key, owner = _classify_stream(f)
        g = groups.setdefault(key, {"workstream": key, "suggested_owner": owner, "finding_count": 0, "max_severity": "info", "rules": set(), "sample_targets": []})
        g["finding_count"] += 1
        sev = str(f.get("severity", "info")).lower()
        if SEV_RANK.get(sev, 0) > SEV_RANK.get(g["max_severity"], 0):
            g["max_severity"] = sev
        g["rules"].add(str(f.get("rule_id", "")))
        t = str(f.get("target", ""))
        if t and len(g["sample_targets"]) < 5 and t not in g["sample_targets"]:
            g["sample_targets"].append(t)

    plan = []
    for g in groups.values():
        plan.append({**g, "rules": sorted(g["rules"])})
    plan.sort(key=lambda x: (-SEV_RANK.get(x["max_severity"], 0), -x["finding_count"]))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={"workstream_count": len(plan), "total_findings": len(raw), "remediation_plan": plan},
        limitations=["Root-cause clustering relies on rule_id prefixes; assign exact repo owners manually."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Cluster findings by root-cause remediation workstream.")
    parser.add_argument("--input", required=True, help="SENTINEL-X report JSON file.")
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
        report = plan_groups(json.loads(path.read_text(encoding="utf-8")), str(path))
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
