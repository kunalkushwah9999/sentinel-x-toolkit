#!/usr/bin/env python3
"""Static multi-tenant Host-header routing & proxy auditor (Nginx/HAProxy/Varnish).

Flags Host-header attack surface in reverse-proxy configs offline:
- Nginx `proxy_set_header Host $http_host;` (passes untrusted client port/Host verbatim!)
- Nginx `server_name _;` default catch-all virtual host forwarding requests without `return 444;`
- HAProxy forwarding `X-Forwarded-Host` verbatim without stripping/overwriting
- Varnish hashing without `req.http.Host`

Usage example:
    python3 scripts/13_web_api_elite/host_header_routing_config_auditor.py --input ./proxy --format json

Limitations & false-positive notes:
- Static proxy-config audit only; verify edge load-balancer host validation separately.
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

TOOL_NAME = "host_header_routing_config_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
SCAN_EXTS = {".conf", ".nginx", ".cfg", ".haproxy", ".vcl"}


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        loc = f"{rel}:{idx}"
        if re.search(r"proxy_set_header\s+Host\s+\$http_host\s*;", line, re.I):
            findings.append(Finding("HOST-NGINX-HTTP-HOST-FORWARD", "Nginx forwards raw $http_host header upstream", "medium", "potential", loc, "Forwarding untrusted `$http_host` can inject arbitrary host/port values into backend URL builders (CWE-644).", "Use explicit canonical `$host` or fixed server name inside `proxy_set_header Host`.", "CWE-644", "high"))
        if re.search(r"http-request\s+set-header\s+X-Forwarded-Host\s+%\[req\.hdr\(Host\)\]", line, re.I):
            findings.append(Finding("HOST-HAPROXY-XFH-RAW", "HAProxy copies client Host header into X-Forwarded-Host", "medium", "potential", loc, "Backends trusting `X-Forwarded-Host` may generate poisoned links or cache keys.", "Validate Host against an ACL allowlist before forwarding.", "CWE-644", "medium"))
    if re.search(r"server_name\s+_\s*;", content) and "return 444" not in content and "return 400" not in content:
        findings.append(Finding("HOST-NGINX-CATCHALL-NO-DROP", "Nginx catch-all server_name '_' does not visibly drop unknown hosts", "medium", "potential", rel, "Default catch-all servers forward arbitrary spoofed Host headers to the app.", "Reject unknown Host headers with `return 444;` in the default server block.", "CWE-644", "medium"))
    if "sub vcl_hash" in content and "req.http.Host" not in content and "req.http.host" not in content:
        findings.append(Finding("HOST-VARNISH-HASH-NO-HOST", "Varnish vcl_hash omits req.http.Host", "high", "potential", rel, "Omitting Host from Varnish cache key risks cross-tenant cache poisoning.", "Include `hash_data(req.http.Host);` inside `vcl_hash`.", "CWE-349", "high"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static proxy-config audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Host-header routing and proxy config auditor.")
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
