#!/usr/bin/env python3
"""Static GraphQL error-formatting & sensitive-variable logging auditor (CWE-209 / CWE-532).

Flags:
- `formatError` returning raw `stacktrace`, `originalError`, or `extensions.exception` to clients
- Logging raw GraphQL `variables` or `operation.variables` (risks logging passwords/OTPs/tokens!)
- `maskedErrors: false` (GraphQL Yoga) exposing internal exceptions

Usage example:
    python3 scripts/13_web_api_elite/api_graphql_error_formatter_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static regex scan only; verify production NODE_ENV branches manually.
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

TOOL_NAME = "api_graphql_error_formatter_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs", ".py"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("GQL-ERR-MASKING-OFF", "high", "CWE-209", re.compile(r"\bmaskedErrors\s*:\s*false\b", re.I), "GraphQL Yoga maskedErrors disabled (leaks internal errors)", "Keep `maskedErrors: true` in production."),
    ("GQL-ERR-STACKTRACE-RETURN", "medium", "CWE-209", re.compile(r"(?:extensions\.exception|stacktrace|originalError\??\.stack)"), "GraphQL formatError references raw stacktrace/originalError", "Strip internal stack traces and return generic error codes with correlation IDs."),
    ("GQL-LOG-RAW-VARIABLES", "medium", "CWE-532", re.compile(r"(?:logger\.\w+|console\.\w+|logging\.\w+)\s*\([^;\n]*\bvariables\b"), "GraphQL operation variables may be logged unredacted", "Scrub password/token/secret/otp fields from GraphQL variables before logging."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    if not re.search(r"(?:graphql|ApolloServer|createYoga|formatError|maskedErrors)", content, re.I):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"GraphQL error/logging flaw '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static GraphQL error-formatting and variable-logging auditor.")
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
