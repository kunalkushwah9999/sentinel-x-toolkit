#!/usr/bin/env python3
"""Audit reverse-proxy mTLS snippets (Nginx, Apache, Envoy) for client-cert verification gaps.

Flags:
- Nginx: `ssl_verify_client optional` / `optional_no_ca` / `off`, missing `ssl_client_certificate`,
  forwarding un-sanitized `$ssl_client_s_dn` without verifying `$ssl_client_verify == SUCCESS`
- Apache: `SSLVerifyClient optional` / `optional_no_ca` / `none`
- Envoy: `require_client_certificate: false`

Usage example:
    python3 scripts/03_network_tls/mtls_config_auditor.py --input nginx_mtls.conf --format json

Limitations & false-positive notes:
- `optional` mTLS is legitimate when backends explicitly enforce `$ssl_client_verify == SUCCESS`
  on protected paths; verify application enforcement.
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

TOOL_NAME = "mtls_config_auditor"
TOOL_VERSION = "0.1.0"


def audit_mtls_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    has_client_ca = bool(re.search(r"\b(?:ssl_client_certificate|SSLCACertificateFile|trusted_ca)\b", content, re.I))
    has_verify_success_check = bool(re.search(r"\$ssl_client_verify\s*!=\s*['\"]?SUCCESS", content, re.I))

    for line_no, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        loc = f"{rel}:{line_no}"

        m_ngx = re.match(r"ssl_verify_client\s+(off|on|optional|optional_no_ca)\s*;", line, re.I)
        if m_ngx:
            mode = m_ngx.group(1).lower()
            if mode == "optional_no_ca":
                findings.append(Finding("MTLS-NGX-NO-CA", "Nginx ssl_verify_client set to 'optional_no_ca'", "critical", "verified", loc, "Accepts client certificates without validating them against a trusted CA!", "Set `ssl_verify_client on;` with a dedicated `ssl_client_certificate`.", "CWE-295", "high"))
            elif mode == "optional" and not has_verify_success_check:
                findings.append(Finding("MTLS-NGX-OPTIONAL-UNCHECKED", "Nginx ssl_verify_client 'optional' without visible SUCCESS check", "high", "potential", loc, "Optional mTLS requires explicit `$ssl_client_verify != SUCCESS` rejection on protected routes.", "Enforce `if ($ssl_client_verify != SUCCESS) { return 403; }` or switch to `on`.", "CWE-295", "medium"))
            elif mode == "off":
                findings.append(Finding("MTLS-NGX-OFF", "Nginx ssl_verify_client explicitly disabled ('off')", "medium", "verified", loc, "Client certificates are not verified at this proxy block.", "Enable `ssl_verify_client on;` if mTLS is expected.", "CWE-295", "high"))
            if mode in {"on", "optional"} and not has_client_ca:
                findings.append(Finding("MTLS-MISSING-CLIENT-CA", "mTLS verification enabled without visible client CA directive", "high", "potential", loc, "No `ssl_client_certificate` directive found in config.", "Configure explicit client CA bundle for mTLS validation.", "CWE-295", "medium"))

        m_ap = re.match(r"SSLVerifyClient\s+(none|optional|optional_no_ca|require)\b", line, re.I)
        if m_ap:
            mode = m_ap.group(1).lower()
            if mode == "optional_no_ca":
                findings.append(Finding("MTLS-APACHE-NO-CA", "Apache SSLVerifyClient set to 'optional_no_ca'", "critical", "verified", loc, "Skips CA validation of client certificates.", "Change to `SSLVerifyClient require`.", "CWE-295", "high"))
            elif mode == "optional":
                findings.append(Finding("MTLS-APACHE-OPTIONAL", "Apache SSLVerifyClient set to 'optional'", "medium", "potential", loc, "Verify downstream app rejects unverified clients on protected endpoints.", "Prefer `SSLVerifyClient require` for dedicated mTLS routes.", "CWE-295", "medium"))

        if re.search(r"require_client_certificate\s*:\s*false\b", line, re.I):
            findings.append(Finding("MTLS-ENVOY-NOT-REQUIRED", "Envoy require_client_certificate set to false", "high", "verified", loc, "Envoy will not enforce mandatory client certificates on this listener.", "Set `require_client_certificate: true` for mTLS endpoints.", "CWE-295", "high"))

        if re.search(r"proxy_set_header\s+.*\$ssl_client_s_dn", line, re.I) and not has_verify_success_check:
            findings.append(Finding("MTLS-DN-HEADER-UNCHECKED", "Client DN header forwarded without visible $ssl_client_verify check", "high", "potential", loc, "Forwarding client cert DN without gating on verified status risks identity spoofing.", "Strip incoming client-cert headers and reject when `$ssl_client_verify != SUCCESS`.", "CWE-290", "medium"))

    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [p for p in sorted(target_path.rglob("*")) if p.is_file() and p.suffix.lower() in {".conf", ".nginx", ".yaml", ".yml", ".json"}]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(audit_mtls_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Static config review only; verify backend header-trust assumptions separately."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Nginx/Apache/Envoy mTLS config snippets offline.")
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
