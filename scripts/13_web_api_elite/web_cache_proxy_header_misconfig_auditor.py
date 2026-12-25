#!/usr/bin/env python3
"""Static reverse-proxy & web-cache misconfiguration auditor (Nginx/Varnish/Apache).

Detects high-impact caching flaws offline (zero live probing!):
- `proxy_ignore_headers` ignoring `Cache-Control`, `Set-Cookie`, or `Vary` (cross-user cache leak!)
- `proxy_cache_valid 200` configured inside `/api/`, `/account/`, `/profile/`, `/auth/` locations
- `proxy_cache_key` missing `$host` or `$scheme` (cross-tenant / HTTP-vs-HTTPS cache poisoning!)
- `proxy_cache_methods` caching `POST` requests

Usage example:
    python3 scripts/13_web_api_elite/web_cache_proxy_header_misconfig_auditor.py --input nginx.conf --format json

Limitations & false-positive notes:
- Static config check only; confirm upstream `proxy_cache_bypass` rules for authenticated traffic.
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

TOOL_NAME = "web_cache_proxy_header_misconfig_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
SCAN_EXTS = {".conf", ".nginx", ".vcl", ".cfg", ".caddy"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("CACHE-IGNORE-SECURITY-HDRS", "critical", "CWE-525", re.compile(r"proxy_ignore_headers\s+[^;\n]*(?:Set-Cookie|Cache-Control|Vary)", re.I), "Proxy ignores Set-Cookie/Cache-Control/Vary headers when caching", "Never ignore `Set-Cookie`/`Cache-Control`/`Vary` on user-facing or authenticated routes."),
    ("CACHE-METHODS-POST", "high", "CWE-525", re.compile(r"proxy_cache_methods\s+[^;\n]*\bPOST\b", re.I), "Proxy configured to cache POST responses", "Restrict `proxy_cache_methods` to `GET HEAD` unless explicitly keyed and non-sensitive."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        loc = f"{rel}:{idx}"
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", loc, f"Proxy cache flaw '{rule_id}' risks cross-user data leakage or poisoning.", rem, cwe, "high", evidence={"line": idx}))
        m_key = re.search(r"proxy_cache_key\s+([^;\n]+);", line, re.I)
        if m_key:
            val = m_key.group(1).lower()
            if "$host" not in val and "$http_host" not in val:
                findings.append(Finding("CACHE-KEY-MISSING-HOST", "proxy_cache_key omits $host (multi-tenant cache collision risk)", "high", "potential", loc, "Without `$host`/`$scheme` in the cache key, different hosts share cached responses.", "Include `$scheme$host$request_uri` inside `proxy_cache_key`.", "CWE-349", "high"))
    if re.search(r"location\s+[~*^]*\s*/(?:api|account|profile|auth|admin|billing)[^\{]*\{[^}]*proxy_cache_valid\s+200", content, re.I | re.S):
        findings.append(Finding("CACHE-SENSITIVE-LOCATION-VALID", "Sensitive /api|/account|/auth location defines proxy_cache_valid 200", "high", "potential", rel, "Caching authenticated or personal API responses risks cross-user disclosure (CWE-525).", "Set `proxy_no_cache 1; proxy_cache_bypass 1;` and `Cache-Control: no-store` on private routes.", "CWE-525", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.endswith(".conf"))
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static proxy-config review only; CDN edge rules are outside local configs."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Nginx/Varnish/Apache cache misconfiguration auditor.")
    parser.add_argument("--input", required=True, help="Config file or directory.")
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
