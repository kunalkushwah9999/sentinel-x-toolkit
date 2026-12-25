#!/usr/bin/env python3
"""Static HTML-to-PDF & headless-browser SSRF/LFI configuration auditor (CWE-918 / CWE-22).

Inspects code using `wkhtmltopdf`, `pdfkit`, `weasyprint`, `puppeteer`, `playwright`, `dompdf`:
- `wkhtmltopdf`/`pdfkit` missing `disable-local-file-access` or passing `enable-local-file-access`
- `weasyprint` rendering HTML without custom safe `url_fetcher` blocking `file://`/internal IPs
- `puppeteer`/`playwright` launching with `--no-sandbox` or rendering untrusted HTML without request interception
- `dompdf` setting `enable_remote: true` / `isRemoteEnabled: true`

Usage example:
    python3 scripts/13_web_api_elite/pdf_generator_ssrf_html_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; network-level egress blocking mitigates runtime SSRF even if absent in code.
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

TOOL_NAME = "pdf_generator_ssrf_html_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java", ".go"}


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"\b(?:wkhtmltopdf|pdfkit)\b", content, re.I):
        if re.search(r"enable-local-file-access", content, re.I):
            findings.append(Finding("PDF-WKHTML-LOCAL-FILE-ENABLED", "wkhtmltopdf/pdfkit explicitly enables local file access (LFI risk!)", "critical", "potential", rel, "Rendering untrusted HTML with local file access allows reading server files (CWE-22).", "Remove `enable-local-file-access` and pass `disable-local-file-access`, plus block egress to internal IPs.", "CWE-22", "high"))
        elif not re.search(r"disable-local-file-access", content, re.I):
            findings.append(Finding("PDF-WKHTML-NO-LFI-FLAG", "wkhtmltopdf/pdfkit lacks visible disable-local-file-access option", "high", "potential", rel, "Local file reads and SSRF are common in HTML-to-PDF converters.", "Add `disable-local-file-access`, disable JS if unneeded, and enforce network egress firewall.", "CWE-918", "medium"))
    if re.search(r"\bweasyprint\b", content, re.I) and not re.search(r"url_fetcher", content, re.I):
        findings.append(Finding("PDF-WEASYPRINT-NO-URL-FETCHER", "WeasyPrint usage lacks custom url_fetcher egress restriction", "high", "potential", rel, "Default WeasyPrint URL fetching can access local files or internal URLs from untrusted HTML.", "Provide a strict `url_fetcher` blocking `file://` and non-allowlisted hosts/IPs.", "CWE-918", "medium"))
    if re.search(r"\b(?:puppeteer|playwright)\b", content, re.I):
        if "--no-sandbox" in content:
            findings.append(Finding("PDF-BROWSER-NO-SANDBOX", "Headless browser launched with --no-sandbox", "medium", "potential", rel, "Disabling Chromium sandbox expands blast radius if untrusted HTML triggers renderer bugs.", "Run sandboxed or inside a locked-down isolated container without credentials/internal network access.", "CWE-250", "high"))
        if re.search(r"\b(?:setContent|goto)\s*\(", content) and not re.search(r"(?:setRequestInterception|page\.route)", content):
            findings.append(Finding("PDF-BROWSER-NO-EGRESS-FILTER", "Puppeteer/Playwright renders HTML without visible request interception", "medium", "potential", rel, "Untrusted HTML/URLs can trigger SSRF or read cloud metadata endpoints via headless browser.", "Intercept and deny non-allowlisted hosts/private IPs and block `file://` requests.", "CWE-918", "medium"))
    if re.search(r"""['"]?(?:isRemoteEnabled|enable_remote)['"]?\s*(?:=>|[:=])\s*true""", content, re.I) and re.search(r"dompdf", content, re.I):
        findings.append(Finding("PDF-DOMPDF-REMOTE-ENABLED", "Dompdf enables remote resource fetching", "high", "potential", rel, "Remote asset fetching in Dompdf introduces SSRF risk.", "Disable remote fetching (`isRemoteEnabled => false`) or restrict hosts strictly.", "CWE-918", "high"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static PDF-generator config review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static HTML-to-PDF and headless-browser SSRF/LFI auditor.")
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
