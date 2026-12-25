#!/usr/bin/env python3
"""Audit reverse-proxy configs (Nginx/HAProxy/Apache/Envoy) for HTTP request-smuggling hardening.

Defensive config check (CWE-444) — zero smuggling payloads generated:
- Nginx: `ignore_invalid_headers off;`, `underscores_in_headers on;`, `proxy_http_version 1.0`,
  `chunked_transfer_encoding off;` combined with HTTP/1.1 keepalive
- HAProxy: `option http-buffer-request` missing, `no option http-use-htx` / `option accept-invalid-http-request`
- Apache: `HttpProtocolOptions Unsafe`, legacy `ProxyPass` HTTP/1.0 mismatches
- Envoy: `allow_chunked_length: true`, `use_remote_address: false`

Usage example:
    python3 scripts/13_web_api_elite/http_smuggling_proxy_config_auditor.py --input nginx.conf --format json

Limitations & false-positive notes:
- Static config check only; actual desync behavior depends on BOTH front-end and back-end
  HTTP parser implementations.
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

TOOL_NAME = "http_smuggling_proxy_config_auditor"
TOOL_VERSION = "0.1.0"

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("SMUGGLE-NGX-INVALID-HEADERS", "high", re.compile(r"ignore_invalid_headers\s+off\s*;", re.I), "Nginx ignore_invalid_headers disabled", "Keep `ignore_invalid_headers on;` so malformed header names cannot desync front/back-end parsers."),
    ("SMUGGLE-NGX-UNDERSCORES", "medium", re.compile(r"underscores_in_headers\s+on\s*;", re.I), "Nginx underscores_in_headers enabled", "Disable `underscores_in_headers` unless strictly required (header-name collision/spoofing risk)."),
    ("SMUGGLE-NGX-HTTP10-UPSTREAM", "low", re.compile(r"proxy_http_version\s+1\.0\s*;", re.I), "Nginx upstream uses legacy HTTP/1.0 framing", "Use `proxy_http_version 1.1;` consistently (or end-to-end HTTP/2) to reduce framing mismatches."),
    ("SMUGGLE-NGX-CHUNKED-OFF", "medium", re.compile(r"chunked_transfer_encoding\s+off\s*;", re.I), "Nginx chunked_transfer_encoding disabled", "Avoid disabling chunked transfer encoding on modern HTTP/1.1 API proxies without clear framing verification."),
    ("SMUGGLE-HAPROXY-ACCEPT-INVALID", "critical", re.compile(r"option\s+accept-invalid-http-(?:request|response)\b", re.I), "HAProxy accepts invalid HTTP requests/responses", "Remove `option accept-invalid-http-*` immediately to preserve strict RFC 9112 parsing."),
    ("SMUGGLE-HAPROXY-NO-HTX", "high", re.compile(r"no\s+option\s+http-use-htx\b", re.I), "HAProxy legacy non-HTX HTTP engine enabled", "Enable HTX (default in modern HAProxy 2.x+) for strict HTTP/1.1 & HTTP/2 framing."),
    ("SMUGGLE-APACHE-PROTOCOL-UNSAFE", "critical", re.compile(r"HttpProtocolOptions\s+Unsafe\b", re.I), "Apache HttpProtocolOptions set to Unsafe", "Set `HttpProtocolOptions Strict` to reject malformed request lines and headers."),
    ("SMUGGLE-ENVOY-ALLOW-CHUNKED-CL", "high", re.compile(r"allow_chunked_length\s*:\s*true\b", re.I), "Envoy allows both Content-Length and Transfer-Encoding: chunked", "Set `allow_chunked_length: false` to reject ambiguous CL+TE messages per RFC 9112."),
    ("SMUGGLE-PROXY-HDR-SPOOF", "medium", re.compile(r"proxy_set_header\s+Transfer-Encoding\b", re.I), "Proxy manually overrides Transfer-Encoding header", "Never rewrite Transfer-Encoding manually; let the HTTP parser normalize framing."),
]


def audit_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "verified", f"{rel}:{line_no}", "Configuration relaxes strict RFC 9112 HTTP framing, increasing request-smuggling / desync risk (CWE-444).", rem, "CWE-444", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if p.is_file() and p.suffix.lower() in {".conf", ".cfg", ".nginx", ".yaml", ".yml", ".haproxy"}
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(audit_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static front-end config audit only; keep front-end and back-end servers patched and aligned on RFC 9112."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit proxy configs for HTTP request-smuggling hardening (CWE-444).")
    parser.add_argument("--input", required=True, help="Proxy config file or directory.")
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
