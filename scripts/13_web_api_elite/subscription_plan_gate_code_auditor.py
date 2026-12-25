#!/usr/bin/env python3
"""Static SaaS subscription/plan/feature-gate authorization auditor (CWE-602 / CWE-863).

Detects multi-tier SaaS billing & entitlement flaws offline:
- Client-supplied `plan`, `tier`, `is_pro`, `is_premium`, `subscription_status`, or `entitlements`
  trusted directly from request bodies
- Fail-open authorization/feature-gate `except` / `catch` blocks returning `True` / `true`!

Usage example:
    python3 scripts/13_web_api_elite/subscription_plan_gate_code_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics inspect single files; confirm entitlement enforcement in billing service.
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

TOOL_NAME = "subscription_plan_gate_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java", ".go"}
CLIENT_PLAN_RE = re.compile(r"""(?:plan|tier|is_?pro|is_?premium|subscription_?status|entitlements?|role)\s*[:=]\s*(?:req\.body|request\.json|request\.data|req\.query|request\.args|params\[)""", re.I)
FAIL_OPEN_RE = re.compile(r"""(?:except|catch)\b[^:{\n]*[:{]\s*(?:return\s+(?:True|true)\b|\n\s*return\s+(?:True|true)\b)""")
GATE_CTX_RE = re.compile(r"(?:has_feature|check_plan|check_quota|is_allowed|can_access|entitle|subscription|billing)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if CLIENT_PLAN_RE.search(line):
            findings.append(Finding("SAAS-CLIENT-CONTROLLED-PLAN", "Subscription plan/tier/role sourced from client request payload", "critical", "potential", f"{rel}:{idx}", "Accepting entitlement flags from client input enables free tier/privilege bypass (CWE-602).", "Resolve plan/tier/entitlements strictly from server-side billing state.", "CWE-602", "high"))
    if GATE_CTX_RE.search(content):
        for m in FAIL_OPEN_RE.finditer(content):
            ln = content[:m.start()].count("\n") + 1
            findings.append(Finding("SAAS-GATE-FAIL-OPEN", "Feature/plan gate returns true inside catch/except block (fail-open!)", "high", "potential", f"{rel}:{ln}", "Returning `true` on errors lets transient failures bypass paid feature or authz gates (CWE-636).", "Fail closed (`return False` / deny) and alert on billing/entitlement service errors.", "CWE-636", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static SaaS subscription/plan/feature-gate auditor.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
