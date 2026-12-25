#!/usr/bin/env python3
"""Static Svelte & Angular DOM-XSS escaping-bypass auditor (CWE-79).

Checks `.svelte`, `.ts`, `.js`, and `.html` frontend templates for:
- Svelte `{@html ...}` raw HTML injection
- Angular `bypassSecurityTrustHtml`, `bypassSecurityTrustScript`, `bypassSecurityTrustResourceUrl`, `bypassSecurityTrustUrl`
- Angular `[innerHTML]` / `[outerHTML]` bindings

Usage example:
    python3 scripts/13_web_api_elite/svelte_angular_dom_xss_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Safe if fed strictly hardcoded strings or output sanitized through DOMPurify.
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

TOOL_NAME = "svelte_angular_dom_xss_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".svelte-kit"}
SCAN_EXTS = {".svelte", ".ts", ".js", ".html", ".htm"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("SVELTE-RAW-HTML", "high", re.compile(r"\{@html\b"), "Svelte {@html ...} renders unescaped HTML (DOM XSS review)", "Avoid `{@html}` or sanitize strictly with DOMPurify before rendering."),
    ("ANGULAR-BYPASS-TRUST", "high", re.compile(r"\bbypassSecurityTrust(?:Html|Script|ResourceUrl|Url|Style)\s*\("), "Angular DomSanitizer bypassSecurityTrust* called", "Remove trust bypass; rely on Angular built-in sanitization or strict allowlist validation."),
    ("ANGULAR-INNERHTML-BIND", "medium", re.compile(r"\[(?:innerHTML|outerHTML)\]\s*="), "Angular template binds raw [innerHTML]/[outerHTML]", "Confirm content is static or strictly sanitized via DOMPurify."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Framework DOM-XSS bypass '{rule_id}' detected.", rem, "CWE-79", "medium", evidence={"line": idx}))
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
    parser = argparse.ArgumentParser(description="Static Svelte and Angular DOM-XSS escaping-bypass auditor.")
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
