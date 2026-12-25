#!/usr/bin/env python3
"""Deep multi-language static XPath 1.0 injection auditor (CWE-643; zero payloads!).

Covers Python (`lxml`/`ElementTree`), Java (`javax.xml.xpath`), PHP (`DOMXPath`), and
C# (`SelectNodes`/`XPathExpression`) dynamic XPath construction (`+`, f-strings, `.format`, `$_GET`, `$var`).

Usage example:
    python3 scripts/13_web_api_elite/xpath_engine_multi_lang_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static pattern scan; verify whether dynamic variables are allowlisted or bound via XPath variable resolvers.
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

TOOL_NAME = "xpath_engine_multi_lang_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "target", "build"}
SCAN_EXTS = {".py", ".java", ".php", ".cs"}

RULES: list[tuple[str, re.Pattern[str], str]] = [
    ("XPATH-PYTHON-DYNAMIC", re.compile(r"""\.(?:xpath|findall|find)\s*\(\s*(?:f['"]|[^)]*(?:\+|\.format\())"""), "Use lxml parameterized variables (`root.xpath('//u[@id=$id]', id=val)`) or strict allowlists."),
    ("XPATH-JAVA-DYNAMIC", re.compile(r"""xpath\.(?:evaluate|compile)\s*\([^;\n]*\+""", re.I), "Use a `XPathVariableResolver` instead of concatenating strings into XPath."),
    ("XPATH-PHP-DYNAMIC", re.compile(r"""->(?:query|evaluate)\s*\(\s*"[^"]*\$"""), "Avoid interpolating PHP variables into DOMXPath queries; validate strictly against allowlists."),
    ("XPATH-DOTNET-DYNAMIC", re.compile(r"""Select(?:Single)?Nodes?\s*\(\s*(?:\$"|[^;\n]*\+)"""), "Use parameterized `XsltContext` variables or strict input validation."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, pat, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, f"Dynamic XPath query construction detected ({rule_id})", "high", "potential", f"{rel}:{idx}", "Building XPath expressions dynamically risks XPath injection (CWE-643).", rem, "CWE-643", "medium", evidence={"line": idx}))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static XPath sink scan only; zero payloads generated."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Multi-language static XPath injection auditor (CWE-643).")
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
