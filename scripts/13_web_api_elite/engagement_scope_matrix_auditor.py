#!/usr/bin/env python3
"""Offline engagement scope-readiness & governance auditor for SENTINEL-X scope policies.

Validates company-assessment or program-scope JSON files BEFORE any authorized engagement:
- Flags missing written-authorization reference / ticket ID
- Flags missing start/end testing window timestamps
- Flags wildcard approved domains lacking explicit `excluded_paths` / `excluded_domains`
- Flags missing rate limits (`requests_per_second` > 10 or missing)
- Flags non-read-only methods (`DELETE`, `PUT`, `PATCH`, `POST`) listed without explicit note
- Reminds operators that listing a domain in a README or JSON file NEVER grants authorization!

Usage example:
    python3 scripts/13_web_api_elite/engagement_scope_matrix_auditor.py --scope scope.json --format json

Limitations & false-positive notes:
- Governance checklist validator only; verify legal authorization documents independently.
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
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "engagement_scope_matrix_auditor"
TOOL_VERSION = "0.1.0"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def audit_engagement(cfg: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    if not cfg.get("authorization_ref") and not cfg.get("program_url"):
        findings.append(Finding("SCOPE-NO-AUTH-REF", "Scope policy lacks authorization_ref or program_url metadata", "high", "verified", target, "Every authorized test must trace to written authorization or an official program policy (a README entry alone is insufficient).", "Record signed SOW/ticket ID or live program policy URL in `authorization_ref`.", None, "high"))
    window = cfg.get("testing_window") or {}
    if not (isinstance(window, dict) and window.get("start") and window.get("end")):
        findings.append(Finding("SCOPE-NO-WINDOW", "Scope policy omits explicit start/end testing_window", "medium", "verified", target, "Time-bounding engagements prevents accidental out-of-window testing.", "Specify ISO-8601 UTC `testing_window.start` and `testing_window.end`.", None, "high"))
    domains = [str(d) for d in (cfg.get("approved_domains") or [])]
    if any(d.startswith("*.") for d in domains) and not (cfg.get("excluded_domains") or cfg.get("excluded_paths")):
        findings.append(Finding("SCOPE-WILDCARD-NO-EXCLUSIONS", "Wildcard approved_domains used without exclusions", "high", "verified", target, "Wildcard subdomains without explicit exclusions risk hitting third-party or destructive hosts.", "Add `excluded_domains` and `excluded_paths` (e.g., `/logout`, `/billing`, `/delete`).", None, "high"))
    rps = cfg.get("rate_limit_rps")
    if rps is None:
        findings.append(Finding("SCOPE-NO-RATE-LIMIT", "Scope policy omits rate_limit_rps ceiling", "medium", "verified", target, "Unbounded request rates violate most program rules and risk service degradation.", "Set conservative `rate_limit_rps` (e.g., <= 5 rps).", None, "high"))
    elif isinstance(rps, (int, float)) and rps > 10:
        findings.append(Finding("SCOPE-HIGH-RATE-LIMIT", f"Scope rate_limit_rps={rps} exceeds safe default (10 rps)", "low", "verified", target, "Confirm client/program explicitly permits high request concurrency.", "Lower `rate_limit_rps` to conservative low-impact bounds unless approved.", None, "medium"))
    methods = {str(m).upper() for m in (cfg.get("allowed_methods") or [])}
    mut = sorted(methods & MUTATING_METHODS)
    if mut and not cfg.get("test_accounts"):
        findings.append(Finding("SCOPE-MUTATING-NO-TEST-ACCOUNTS", f"Mutating methods {mut} listed without test_accounts metadata", "high", "verified", target, "State-changing tests must only use dedicated synthetic test accounts, never real user data.", "Document isolated synthetic `test_accounts` references (no plaintext passwords!) or restrict to read-only methods.", None, "high"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-scope-governance", target, started, utc_now_iso(), findings, {"approved_domains_count": len(domains), "authorization_notice": "Policy files document intent only; never treat a README domain as authorization."}, ["Offline governance validator only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate engagement scope-policy governance completeness offline.")
    parser.add_argument("--scope", required=True, help="Scope JSON policy file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.scope)
    if not path.is_file():
        logger.error("Scope file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_engagement(json.loads(path.read_text(encoding="utf-8")), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid scope JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
