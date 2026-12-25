#!/usr/bin/env python3
"""Static HTTP header / CRLF injection auditor across Python, Node, Java, PHP, Go (CWE-113).

Flags response-header setters (`res.setHeader`, `response.headers[...]`, `addHeader`,
`header(...)`, `w.Header().Set`) consuming raw request query/body/header values without
visible CR/LF sanitization (`replace`, `strip`, `sanitize`).

Usage example:
    python3 scripts/13_web_api_elite/crlf_response_splitting_code_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Modern HTTP servers reject raw `\r\n` inside headers automatically, but header value
  injection (`Set-Cookie`, `Location`, `Content-Disposition`) still matters even without splitting.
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

TOOL_NAME = "crlf_response_splitting_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "target", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".php", ".go", ".rb"}

HDR_SINK_RE = re.compile(
    r"""(?:res\.(?:setHeader|header|set)|resp(?:onse)?\.headers\[[^\]]+\]\s*=|response\.addHeader|response\.setHeader|header\s*\(\s*['"][A-Za-z-]+:|Header\(\)\.(?:Set|Add))\s*[^;\n]*(?:req\.(?:query|params|body|headers)|request\.(?:args|GET|POST|form|headers)|\$_(?:GET|POST|REQUEST)|r\.URL\.Query)""",
    re.I,
)
STRIP_RE = re.compile(r"(?:replace\s*\([^)]*\\r|replace\s*\([^)]*\\n|strip\s*\(|sanitize)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if HDR_SINK_RE.search(line) and not STRIP_RE.search(line):
            findings.append(Finding("CRLF-HEADER-USER-INPUT", "HTTP response header populated from raw request input", "medium", "potential", f"{rel}:{idx}", "Unvalidated user input in HTTP headers risks header/CRLF injection (CWE-113).", "Reject or strip `\\r`/`\\n` and validate dynamic header values against strict allowlists.", "CWE-113", "medium", evidence={"line": idx}))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check only; zero CRLF payloads generated."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static HTTP header and CRLF injection auditor (CWE-113).")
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
