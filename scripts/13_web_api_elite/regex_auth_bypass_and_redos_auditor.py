#!/usr/bin/env python3
"""Static auditor for security regex bugs (unanchored host regexes, dotless TLDs, ReDoS).

Inspects regex literals used in Python/JS/TS security/URL/origin/email validation:
- Domain regexes missing `\\.` dot escaping (e.g., `example.com` matches `exampleXcom`!)
- Domain/URL allowlist regexes missing `^` and `$` / `\\Z` anchors
- Nested quantifiers prone to catastrophic backtracking / ReDoS (`(a+)+`, `(\\w+)*`, `(.+)+`)

Usage example:
    python3 scripts/13_web_api_elite/regex_auth_bypass_and_redos_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Heuristic regex inspection only; verify actual input lengths and RE2 usage separately.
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

TOOL_NAME = "regex_auth_bypass_and_redos_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go", ".java"}

DOMAIN_REGEX_RE = re.compile(r"""(?:re\.compile\s*\(\s*r?['"]([^'"]*https?://[^'"]*)['"]|/(https?://[^/\n]{3,})/i?\b)""", re.I)
REDOS_RE = re.compile(r"""\([^()]*[+*][^()]*\)[+*]""")


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        dm = DOMAIN_REGEX_RE.search(line)
        if dm:
            pat = dm.group(1) or dm.group(2) or ""
            if not pat.startswith("^") or not (pat.endswith("$") or pat.endswith("\\Z")):
                findings.append(Finding("REGEX-UNANCHORED-URL-ALLOWLIST", "URL/origin allowlist regex lacks ^ and $ / \\Z anchors", "high", "potential", loc, "Unanchored URL regexes allow prefix/suffix attacker-domain bypasses (CWE-185).", "Anchor both ends (`^...\\Z`) or prefer structured URL hostname parsing.", "CWE-185", "high"))
            if re.search(r"[a-z0-9-](?<!\\)\.[a-z]{2,}", pat, re.I):
                findings.append(Finding("REGEX-UNESCAPED-DOMAIN-DOT", "URL/domain regex contains unescaped dot '.'", "medium", "potential", loc, "Unescaped `.` matches any character (e.g., `exampleXcom`).", "Escape literal dots (`\\.`) or compare parsed hostnames directly.", "CWE-185", "high"))
        if ("re.compile" in line or "new RegExp" in line) and REDOS_RE.search(line):
            findings.append(Finding("REGEX-NESTED-QUANTIFIER-REDOS", "Regex literal contains nested quantifiers (potential ReDoS)", "medium", "potential", loc, "Nested quantifiers like `(a+)+` can cause exponential backtracking on crafted inputs (CWE-1333).", "Flatten quantifiers, bound input lengths, or use linear-time regex engines (RE2).", "CWE-1333", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static regex heuristics only; no backtracking test strings executed."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for unanchored security regexes and nested-quantifier ReDoS.")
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
