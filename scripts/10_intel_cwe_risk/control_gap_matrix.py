#!/usr/bin/env python3
"""Build a defensive control-gap matrix mapping findings against core web/API control themes.

Control themes align with OWASP ASVS / API Security Top 10:
`authentication`, `authorization`, `session_management`, `input_validation`, `cryptography_tls`,
`security_headers_cors`, `data_protection`, `logging_error_handling`, `supply_chain`, `api_resource_limits`.

Usage example:
    python3 scripts/10_intel_cwe_risk/control_gap_matrix.py --input report.json --format json

Limitations & false-positive notes:
- Findings indicate potential control gaps; absence of findings means "no automated issue observed",
  not verified control adequacy.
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
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "control_gap_matrix"
TOOL_VERSION = "0.1.0"

CWE_TO_THEME: dict[str, str] = {
    "CWE-287": "authentication", "CWE-306": "authentication", "CWE-307": "authentication", "CWE-308": "authentication", "CWE-521": "authentication", "CWE-916": "authentication",
    "CWE-250": "authorization", "CWE-269": "authorization", "CWE-284": "authorization", "CWE-636": "authorization", "CWE-862": "authorization", "CWE-863": "authorization",
    "CWE-352": "session_management", "CWE-384": "session_management", "CWE-613": "session_management", "CWE-614": "session_management",
    "CWE-20": "input_validation", "CWE-22": "input_validation", "CWE-78": "input_validation", "CWE-79": "input_validation", "CWE-89": "input_validation", "CWE-113": "input_validation", "CWE-434": "input_validation", "CWE-502": "input_validation", "CWE-601": "input_validation", "CWE-611": "input_validation", "CWE-918": "input_validation", "CWE-943": "input_validation", "CWE-1321": "input_validation",
    "CWE-295": "cryptography_tls", "CWE-297": "cryptography_tls", "CWE-298": "cryptography_tls", "CWE-319": "cryptography_tls", "CWE-326": "cryptography_tls", "CWE-327": "cryptography_tls", "CWE-328": "cryptography_tls", "CWE-330": "cryptography_tls", "CWE-338": "cryptography_tls", "CWE-760": "cryptography_tls",
    "CWE-693": "security_headers_cors", "CWE-942": "security_headers_cors", "CWE-1021": "security_headers_cors",
    "CWE-200": "data_protection", "CWE-312": "data_protection", "CWE-359": "data_protection", "CWE-525": "data_protection", "CWE-538": "data_protection", "CWE-598": "data_protection", "CWE-798": "data_protection",
    "CWE-117": "logging_error_handling", "CWE-209": "logging_error_handling", "CWE-532": "logging_error_handling",
    "CWE-829": "supply_chain", "CWE-1104": "supply_chain",
    "CWE-400": "api_resource_limits", "CWE-770": "api_resource_limits",
}
ALL_THEMES = sorted(set(CWE_TO_THEME.values()))
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def build_matrix(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    raw = data.get("findings")
    if not isinstance(raw, list):
        raise ValueError("Input JSON must contain a 'findings' array.")

    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in raw:
        if not isinstance(f, dict):
            continue
        theme = CWE_TO_THEME.get(str(f.get("cwe") or "").upper(), "other")
        buckets[theme].append(f)

    matrix: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    for theme in [*ALL_THEMES, *(["other"] if "other" in buckets else [])]:
        items = buckets.get(theme, [])
        max_sev = max((str(i.get("severity", "info")).lower() for i in items), key=lambda s: SEV_RANK.get(s, 0), default="none")
        status = "gap_observed" if items and max_sev in {"critical", "high", "medium"} else ("minor_notes" if items else "no_issues_observed")
        matrix[theme] = {
            "status": status,
            "finding_count": len(items),
            "highest_severity": max_sev,
            "sample_rules": sorted({str(i.get("rule_id", "")) for i in items})[:5],
        }
        if max_sev in {"critical", "high"}:
            findings.append(Finding("CTRL-GAP-HIGH", f"Control domain '{theme}' shows {len(items)} finding(s) (max={max_sev})", max_sev, "potential", theme, f"Recurring high-impact findings indicate defensive control gaps in '{theme}'.", f"Review architecture and regression tests for '{theme}' controls.", "CWE-1059", "high", evidence={"count": len(items), "max_severity": max_sev}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"themes_with_gaps": sum(1 for v in matrix.values() if v["status"] == "gap_observed"), "control_matrix": matrix},
        limitations=["Absence of findings in a control theme does not guarantee full control compliance."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build defensive control-gap matrix from findings JSON.")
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
        report = build_matrix(json.loads(path.read_text(encoding="utf-8")), str(path))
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
