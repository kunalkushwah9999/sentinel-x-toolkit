#!/usr/bin/env python3
"""Static source auditor for dynamic LDAP filter and XPath query construction (CWE-90 / CWE-643).

Zero exploit payloads — detects unescaped interpolation/concatenation inside LDAP `.search()` /
`ldap_search()` and XPath `.xpath()` / `compile()` calls lacking `escape_filter_chars` or
parameterized variables!

Usage example:
    python3 scripts/13_web_api_elite/ldap_xpath_sink_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static line/AST scan; verify whether helper sanitizers wrap inputs upstream.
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

TOOL_NAME = "ldap_xpath_sink_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".java", ".cs", ".php", ".rb", ".go"}

LDAP_CALL_RE = re.compile(r"\b(?:search_s|search_st|search_ext|ldap_search|ctx\.search|Filter\.create)\s*\([^)]*(?:f['\"]|\+|%|\.format\(|`[^`]*\$\{)", re.I)
LDAP_SAFE_RE = re.compile(r"escape_filter_chars|escape_dn_chars|ldap_escape|EscapeLDAP", re.I)
XPATH_CALL_RE = re.compile(r"\b(?:xpath|selectNodes|selectSingleNode|SelectNodes|SelectSingleNode|evaluate)\s*\([^)]*(?:f['\"]|\+|%|\.format\(|`[^`]*\$\{)", re.I)
XPATH_SAFE_RE = re.compile(r"XPathVariableResolver|variables=|escape_xpath", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        ctx = "\n".join(lines[max(0, idx - 4):idx + 1])
        if LDAP_CALL_RE.search(line) and not LDAP_SAFE_RE.search(ctx):
            findings.append(Finding("LDAP-DYNAMIC-FILTER", "Dynamic LDAP filter constructed via string formatting/concatenation", "high", "potential", f"{rel}:{idx + 1}", "Unescaped user input in LDAP search filters enables LDAP injection (CWE-90).", "Escape inputs with `escape_filter_chars()` / `ldap_escape()` or structured LDAP filter builders.", "CWE-90", "medium", evidence={"line": idx + 1}))
        if XPATH_CALL_RE.search(line) and not XPATH_SAFE_RE.search(ctx):
            findings.append(Finding("XPATH-DYNAMIC-QUERY", "Dynamic XPath expression constructed via string formatting/concatenation", "high", "potential", f"{rel}:{idx + 1}", "Concatenating untrusted input into XPath queries enables XPath injection (CWE-643).", "Use parameterized XPath variables (`XPathVariableResolver` / `lxml` variable bindings).", "CWE-643", "medium", evidence={"line": idx + 1}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static pattern scan only; emits zero injection payloads."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for LDAP and XPath dynamic query sinks.")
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
