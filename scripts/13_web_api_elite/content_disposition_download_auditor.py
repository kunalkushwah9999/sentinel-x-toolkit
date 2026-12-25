#!/usr/bin/env python3
"""Static file-download & Content-Disposition security auditor (CWE-79 / CWE-22).

Flags download handlers (`send_file`, `send_from_directory`, `FileResponse`, `res.download`,
`Content-Disposition`) missing safe download headers or filename sanitization:
- `Content-Disposition: inline` on user-uploaded content (stored XSS risk for HTML/SVG!)
- Unsanitized client filename interpolated directly into `Content-Disposition: attachment; filename=...`
- Download handlers missing `X-Content-Type-Options: nosniff`

Usage example:
    python3 scripts/13_web_api_elite/content_disposition_download_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Upstream CDN/Nginx `nosniff` headers may mitigate missing app-layer headers.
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

TOOL_NAME = "content_disposition_download_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".java", ".go", ".rb"}

DL_CTX_RE = re.compile(r"(?:send_file|send_from_directory|FileResponse|res\.download|Content-Disposition)", re.I)
INLINE_RE = re.compile(r"""Content-Disposition['"]?\s*\]?\s*[:=,]\s*['"]inline\b""", re.I)
DYNAMIC_FNAME_RE = re.compile(r"""filename\s*=\s*(?:["']?\{|\$\{|['"]\s*\+|f['"])""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not DL_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if INLINE_RE.search(line):
            findings.append(Finding("DL-INLINE-CONTENT-DISPOSITION", "Content-Disposition: inline used in download handler", "medium", "potential", f"{rel}:{idx}", "Serving user-controlled files inline risks stored XSS (SVG/HTML).", "Serve untrusted downloads with `Content-Disposition: attachment` from a sandboxed domain.", "CWE-79", "medium"))
        if DYNAMIC_FNAME_RE.search(line):
            findings.append(Finding("DL-DYNAMIC-FILENAME-HEADER", "Dynamic filename interpolated into Content-Disposition header", "medium", "potential", f"{rel}:{idx}", "Unsanitized filenames risk header quoting issues, CRLF, or misleading extensions.", "Sanitize basename strictly (strip quotes/CRLF/slashes) and use `secure_filename` / RFC 5987 encoding.", "CWE-116", "medium"))
    if "nosniff" not in content.lower():
        findings.append(Finding("DL-MISSING-NOSNIFF", "Download handler lacks visible X-Content-Type-Options: nosniff", "low", "potential", rel, "Missing `nosniff` lets older browsers MIME-sniff active content.", "Set `X-Content-Type-Options: nosniff` on download responses (or globally at edge).", "CWE-16", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static handler check only; edge/CDN response headers are not inspected."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static file-download and Content-Disposition security auditor.")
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
