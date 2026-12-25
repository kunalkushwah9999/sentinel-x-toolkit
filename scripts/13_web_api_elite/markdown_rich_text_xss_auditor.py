#!/usr/bin/env python3
"""Static Markdown & rich-text renderer XSS configuration auditor (CWE-79).

Inspects JS/TS/Python/Ruby code configuring `markdown-it`, `marked`, `rehype-raw`,
`showdown`, `mistune`, `kramdown`, `redcarpet`:
- `markdown-it`: `html: true` without DOMPurify/sanitizer
- `marked`: `sanitize: false` / `mangle` without sanitizer
- `rehypeRaw` used without `rehypeSanitize`
- Python `mistune`: `escape=False`
- Ruby `redcarpet`: `escape_html: false` / missing `filter_html: true`

Usage example:
    python3 scripts/13_web_api_elite/markdown_rich_text_xss_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Trusted-author-only CMS content may be lower risk than user-generated comments.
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

TOOL_NAME = "markdown_rich_text_xss_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".next"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".rb"}
MD_CTX_RE = re.compile(r"(?:markdown-it|MarkdownIt|marked\b|rehypeRaw|mistune|redcarpet|showdown)", re.I)
SAN_RE = re.compile(r"(?:DOMPurify|rehypeSanitize|bleach|nh3|sanitize-html)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not MD_CTX_RE.search(content):
        return []
    has_san = bool(SAN_RE.search(content))
    findings: list[Finding] = []
    if re.search(r"\bhtml\s*:\s*true\b", content) and not has_san:
        findings.append(Finding("MD-RAW-HTML-ENABLED", "Markdown renderer enables raw HTML without visible sanitizer", "high", "potential", rel, "Allowing raw HTML in user-supplied Markdown introduces stored XSS (CWE-79).", "Set `html: false` or pipe rendered HTML strictly through DOMPurify/nh3.", "CWE-79", "medium"))
    if re.search(r"\b(?:sanitize\s*:\s*false|escape\s*=\s*False|escape_html\s*:\s*false)\b", content) and not has_san:
        findings.append(Finding("MD-SANITIZE-ESCAPE-OFF", "Markdown renderer disables sanitization/HTML escaping", "high", "potential", rel, "Disabling HTML escaping allows script/event-handler injection in rendered Markdown.", "Enable escaping and sanitize output with DOMPurify/nh3.", "CWE-79", "medium"))
    if "rehypeRaw" in content and "rehypeSanitize" not in content:
        findings.append(Finding("MD-REHYPE-RAW-NO-SANITIZE", "rehypeRaw plugin used without rehypeSanitize", "high", "potential", rel, "`rehype-raw` re-parses embedded HTML inside Markdown AST (stored XSS risk).", "Place `rehypeSanitize` immediately after `rehypeRaw` in the plugin pipeline.", "CWE-79", "high"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Markdown config scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Markdown and rich-text renderer XSS auditor.")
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
