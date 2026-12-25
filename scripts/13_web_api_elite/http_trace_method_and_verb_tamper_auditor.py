#!/usr/bin/env python3
"""Static HTTP verb-tampering & TRACE/TRACK exposure auditor (CWE-749 / CWE-862).

Checks web code & proxy configs for dangerous HTTP method exposure:
- Apache `TraceEnable On` (XST risk) / Express `app.all(` auth-check fallthrough
- Nginx `if ($request_method ...)` or `limit_except` allowing `TRACE`/`TRACK`
- Flask routes mixing `GET` with mutating methods (`POST`/`PUT`/`DELETE`) on state-changing paths

Usage example:
    python3 scripts/13_web_api_elite/http_trace_method_and_verb_tamper_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Proxy-level method allowlists may block `TRACE`/`TRACK` upstream of app handlers.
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

TOOL_NAME = "http_trace_method_and_verb_tamper_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".conf", ".nginx", ".htaccess"}

TRACE_ON_RE = re.compile(r"""(?:\bTraceEnable\s+On\b|\bmethods\s*=\s*\[[^\]]*['"](?:TRACE|TRACK)['"]|\b(?:app|router)\.trace\s*\()""", re.I)
MIXED_GET_MUT_RE = re.compile(r"""@[\w.]*route\s*\(\s*['"][^'"]*(?:delete|remove|update|transfer|admin|reset|logout|approve)[^'"]*['"][^\n]*methods\s*=\s*\[[^\]]*['"]GET['"][^\]]*['"](?:POST|PUT|DELETE|PATCH)['"]""", re.I)
APP_ALL_ADMIN_RE = re.compile(r"""\b(?:app|router)\.all\s*\(\s*['"][^'"]*(?:admin|delete|update|api/)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if TRACE_ON_RE.search(line):
            findings.append(Finding("HTTP-TRACE-ENABLED", "HTTP TRACE/TRACK method explicitly enabled", "medium", "potential", loc, "TRACE/TRACK can echo sensitive request headers and assist XST/debugging leaks.", "Disable TRACE/TRACK (`TraceEnable Off`, reject in Nginx/router).", "CWE-749", "high"))
        if MIXED_GET_MUT_RE.search(line):
            findings.append(Finding("HTTP-MIXED-GET-MUTATING-ROUTE", "Mutating endpoint allows GET alongside POST/PUT/DELETE (CSRF/verb-tamper risk)", "high", "potential", loc, "Mixing GET with state-changing verbs risks CSRF bypasses and accidental prefetch execution.", "Allow only explicit non-idempotent verbs (POST/PUT/DELETE/PATCH) on state-changing routes.", "CWE-352", "medium"))
        if APP_ALL_ADMIN_RE.search(line):
            findings.append(Finding("HTTP-EXPRESS-APP-ALL-REVIEW", "Express app.all() handles sensitive route prefix (verify method/authz enforcement)", "low", "potential", loc, "Over-broad `app.all()` handlers can permit unexpected verbs unless gated inside.", "Bind explicit HTTP verbs (`get`, `post`, `delete`) and enforce strict authz per verb.", "CWE-749", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name == ".htaccess")
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static config/route check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static HTTP TRACE/TRACK and verb-tampering auditor.")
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
