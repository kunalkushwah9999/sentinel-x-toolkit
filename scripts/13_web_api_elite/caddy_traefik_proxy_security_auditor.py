#!/usr/bin/env python3
"""Static Caddyfile & Traefik reverse-proxy security auditor (CWE-319/295/200).

Flags:
- Traefik `api.insecure: true` (unauthenticated admin/route dashboard!)
- Traefik `insecureSkipVerify: true` or `forwardedHeaders.insecure: true`
- Caddy `tls_insecure_skip_verify`, `file_server browse` (directory listings!), or `auto_https off`

Usage example:
    python3 scripts/13_web_api_elite/caddy_traefik_proxy_security_auditor.py --input ./proxy --format json

Limitations & false-positive notes:
- Static config check only; firewalling on private networks may mitigate dashboard exposure.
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

TOOL_NAME = "caddy_traefik_proxy_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("TRAEFIK-API-INSECURE", "critical", "CWE-200", re.compile(r"insecure\s*:\s*true", re.I), "Traefik insecure dashboard/forwardedHeaders flag enabled", "Disable `api.insecure` and `forwardedHeaders.insecure`; restrict dashboard with auth/internal ACLs."),
    ("PROXY-TLS-SKIP-VERIFY", "high", "CWE-295", re.compile(r"(?:insecureSkipVerify\s*:\s*true|tls_insecure_skip_verify)", re.I), "Reverse proxy disables upstream TLS certificate verification", "Remove TLS skip-verify and trust valid CA certificates."),
    ("CADDY-BROWSE-ON", "medium", "CWE-548", re.compile(r"\bfile_server\s+browse\b"), "Caddy enables directory browsing", "Remove `browse` from `file_server` in production."),
    ("CADDY-AUTO-HTTPS-OFF", "high", "CWE-319", re.compile(r"\bauto_https\s+off\b"), "Caddy disables automatic HTTPS", "Keep `auto_https` enabled for public sites."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Proxy config pattern '{rule_id}' detected.", rem, cwe, "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and (p.name.lower().startswith("caddyfile") or p.suffix.lower() in {".yml", ".yaml", ".toml", ".caddy"})
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-proxy-config", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Caddy/Traefik config review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Caddyfile and Traefik proxy security auditor.")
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
