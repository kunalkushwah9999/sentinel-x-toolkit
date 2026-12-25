#!/usr/bin/env python3
"""Convert SENTINEL-X JSON reports or triage bundles into retest & closure checklists.

Generates enterprise remediation verification checklists (JSON or Markdown) assigning default
SLA windows (`critical`: 7d, `high`: 14d, `medium`: 30d, `low`: 60d, `info`: 90d), regression-test
prompts, and owner/evidence sign-off columns — zero exploit payloads!

Usage example:
    python3 scripts/13_web_api_elite/finding_retest_checklist_generator.py \
        --input triage_bundle.json --format json --output retest_plan.json

Limitations & false-positive notes:
- Default SLA windows are advisory guidelines; override with internal company SLA policy.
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
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    atomic_write_text,
    configure_logging,
    emit_report,
    utc_now_iso,
)

TOOL_NAME = "finding_retest_checklist_generator"
TOOL_VERSION = "0.1.0"
SLA_DAYS = {"critical": 7, "high": 14, "medium": 30, "low": 60, "info": 90}


def generate_checklist(data: dict[str, Any], target: str) -> tuple[ToolReport, str]:
    started = utc_now_iso()
    items_raw: list[dict[str, Any]] = []
    if isinstance(data.get("findings"), list) and data["findings"]:
        items_raw = [x for x in data["findings"] if isinstance(x, dict)]
    elif isinstance((data.get("metadata") or {}).get("review_queue"), list):
        items_raw = [x for x in data["metadata"]["review_queue"] if isinstance(x, dict)]

    checklist: list[dict[str, Any]] = []
    md_lines = ["# Remediation Retest & Closure Checklist", "", "| # | Severity | SLA | Rule / CWE | Target | Regression Test Check | Sign-off |", "|---:|---|---:|---|---|---|---|"]
    for idx, it in enumerate(items_raw, 1):
        sev = str(it.get("severity") or "info").lower()
        sla = SLA_DAYS.get(sev, 90)
        rule = str(it.get("rule_id") or "UNKNOWN")
        cwe = str(it.get("cwe") or "UNMAPPED")
        tgt = str(it.get("target") or "")
        rem = str(it.get("remediation") or "Apply vendor/OWASP recommended hardening.")
        check = f"Re-run relevant SENTINEL-X auditor + add automated negative unit test verifying fix ({cwe})."
        checklist.append({"index": idx, "rule_id": rule, "cwe": cwe, "severity": sev, "sla_days": sla, "target": tgt, "remediation": rem, "verification_step": check, "status": "pending_retest", "owner": "", "closure_evidence_ref": ""})
        md_lines.append(f"| {idx} | `{sev.upper()}` | {sla}d | `{rule}` / `{cwe}` | `{tgt}` | {check} | [ ] Verified |")

    report = ToolReport(TOOL_NAME, TOOL_VERSION, "offline-retest-planner", target, started, utc_now_iso(), [], {"items_count": len(checklist), "checklist": checklist}, ["Generates defensive verification plans only; does not confirm remediation automatically."])
    return report, "\n".join(md_lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate retest & closure checklists from SENTINEL-X JSON/triage bundles.")
    parser.add_argument("--input", required=True, help="SENTINEL-X JSON report or triage bundle.")
    parser.add_argument("--markdown-output", help="Optional path to write a Markdown checklist table.")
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
        report, md = generate_checklist(json.loads(path.read_text(encoding="utf-8")), str(path))
        if args.markdown_output:
            atomic_write_text(args.markdown_output, md)
        emit_report(report, fmt=args.format, output_path=args.output)
        return EXIT_OK
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
