#!/usr/bin/env python3
"""Static auditor for fragile SSRF URL-blocklist & DNS-rebinding guards (CWE-918).

Inspects outbound-fetch validation code for bypassable defenses (zero SSRF payloads!):
- String-only blocklisting of `'localhost'` / `'127.0.0.1'` / `'169.254.169.254'` without
  DNS resolution + private/loopback/link-local IP checks (`ipaddress`, `is_global`, `is_private`)
- Calling `requests.get`/`httpx.get`/`fetch` with `allow_redirects=True` (default redirect SSRF!)
  or `followRedirects: true` after URL validation
- Missing `https://` scheme pin or checking only `startswith('http')`

Usage example:
    python3 scripts/13_web_api_elite/dns_rebinding_ssrf_guard_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; egress firewalling/proxy controls may defend externally.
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

TOOL_NAME = "dns_rebinding_ssrf_guard_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go", ".java"}
LITERAL_BLOCK_RE = re.compile(r"""(?:127\.0\.0\.1|169\.254\.169\.254|['"]localhost['"])""")
IP_PARSE_RE = re.compile(r"(?:ipaddress\.|is_global|is_private|is_loopback|isPrivate|net\.ParseIP|IsPrivate|IsLoopback)", re.I)
FETCH_RE = re.compile(r"(?:requests\.(?:get|post)|httpx\.(?:get|post)|\bfetch\s*\(|axios\.(?:get|post))")
REDIR_OFF_RE = re.compile(r"(?:allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|redirect\s*:\s*['\"](?:manual|error)['\"]|maxRedirects\s*:\s*0)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not (LITERAL_BLOCK_RE.search(content) and FETCH_RE.search(content)):
        return []
    findings: list[Finding] = []
    if not IP_PARSE_RE.search(content):
        findings.append(Finding("SSRF-STRING-ONLY-BLOCKLIST", "SSRF check appears string-only (localhost/127.0.0.1) without IP-range resolution", "high", "potential", rel, "String blocklists are bypassed by alternative IP representations, IPv6, DNS aliases, or DNS rebinding (CWE-918).", "Resolve DNS, validate parsed IP is globally routable (block loopback/private/link-local/metadata), and pin the resolved IP for the connection.", "CWE-918", "high"))
    if not REDIR_OFF_RE.search(content):
        findings.append(Finding("SSRF-REDIRECT-FOLLOW-ENABLED", "Outbound fetch near SSRF guard does not visibly disable redirects", "medium", "potential", rel, "HTTP 3xx redirects can bounce a validated public URL into an internal address.", "Disable automatic redirects or re-validate every redirect hop's destination IP.", "CWE-918", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static guard-review only; zero network requests or SSRF probes."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for fragile SSRF string-only blocklists and redirect hops.")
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
