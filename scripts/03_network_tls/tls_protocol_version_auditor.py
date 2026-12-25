#!/usr/bin/env python3
"""Audit negotiated TLS protocol versions against TLS 1.2 / TLS 1.3 baselines.

Default offline mode parses JSON/TXT scan exports:
`[{"host": "app.example.test", "port": 443, "protocols": ["TLSv1.0", "TLSv1.2", "TLSv1.3"]}]`
or `{"app.example.test": ["TLSv1.2", "TLSv1.3"]}`.

Optional active single-peer check (`--host` + `--port`) requires **both** `--scope` matching
the exact host/port/category (`tls_check`) **and** `--confirm-authorized`.

Usage example:
    python3 scripts/03_network_tls/tls_protocol_version_auditor.py --input tls_export.json --format json

Limitations & false-positive notes:
- Offline export mode verifies only reported protocols.
- Active mode checks only the peer's default negotiated version without multi-handshake enumeration.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_VIOLATION,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "tls_protocol_version_auditor"
TOOL_VERSION = "0.1.0"

DEPRECATED_PROTOS = {
    "sslv2": ("critical", "SSLv2 is cryptographically broken (DROWN)."),
    "sslv3": ("critical", "SSLv3 is vulnerable to POODLE."),
    "tlsv1": ("high", "TLS 1.0 is deprecated (RFC 8996)."),
    "tlsv1.0": ("high", "TLS 1.0 is deprecated (RFC 8996)."),
    "tlsv1.1": ("high", "TLS 1.1 is deprecated (RFC 8996)."),
}


def _norm_proto(raw: str) -> str:
    return raw.strip().lower().replace(" ", "").replace("_", ".")


def audit_entries(entries: list[dict[str, Any]], target: str, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for entry in entries:
        host = str(entry.get("host", "unknown"))
        port = entry.get("port", 443)
        ep = f"{host}:{port}"
        protos = [str(p) for p in (entry.get("protocols") or [])]
        norm_set = {_norm_proto(p) for p in protos}
        for p in protos:
            np = _norm_proto(p)
            if np in DEPRECATED_PROTOS:
                sev, desc = DEPRECATED_PROTOS[np]
                findings.append(Finding("TLS-DEPRECATED-PROTOCOL", f"Deprecated protocol '{p}' enabled on {ep}", sev, "verified", ep, desc, "Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1 and allow TLS 1.2 and TLS 1.3 only.", "CWE-327", "high", evidence={"protocol": p}))
        if protos and not (norm_set & {"tlsv1.2", "tlsv1.3", "tls1.2", "tls1.3"}):
            findings.append(Finding("TLS-NO-MODERN-PROTOCOL", f"No TLS 1.2/1.3 observed on {ep}", "high", "verified", ep, "Endpoint lacks support for modern TLS versions.", "Enable TLS 1.2 (AEAD ciphers) and TLS 1.3.", "CWE-327", "high"))
        elif protos and not (norm_set & {"tlsv1.3", "tls1.3"}):
            findings.append(Finding("TLS-NO-TLS13", f"TLS 1.3 not advertised on {ep}", "info", "informational", ep, "TLS 1.3 reduces handshake latency and removes legacy cipher negotiation risks.", "Enable TLS 1.3 alongside hardened TLS 1.2.", "CWE-326", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"endpoints_checked": len(entries)},
        limitations=["Active mode negotiates a single default TLS handshake; use offline exports for full version matrices."],
    )


def _probe_single_tls(host: str, port: int, timeout: float) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            ver = tls.version() or "unknown"
            return {"host": host, "port": port, "protocols": [ver]}


def _load_entries(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    if isinstance(data, dict):
        return [{"host": k, "port": 443, "protocols": v if isinstance(v, list) else [v]} for k, v in data.items()]
    raise ValueError("JSON must be an array of {host, port, protocols} objects or host->protocols map.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit TLS protocol versions offline or via single scoped handshake.")
    parser.add_argument("--input", help="Offline JSON export of host protocols.")
    parser.add_argument("--host", help="Single in-scope target host (requires --scope and --confirm-authorized).")
    parser.add_argument("--port", type=int, default=443)
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    if bool(args.input) == bool(args.host):
        logger.error("Specify exactly one of --input (offline) or --host (active scoped).")
        return EXIT_INPUT_ERROR
    try:
        if args.input:
            p = Path(args.input)
            if not p.is_file():
                logger.error("Input file not found: %s", p)
                return EXIT_INPUT_ERROR
            report = audit_entries(_load_entries(p), str(p))
        else:
            if not args.scope:
                raise ScopeViolation("--scope is required for active --host checks.")
            scope = ScopeConfig.from_file(args.scope)
            scope.assert_authorized(f"https://{args.host}:{args.port}/", category="tls_check", authorized=args.confirm_authorized)
            report = audit_entries([_probe_single_tls(args.host, args.port, args.timeout)], f"{args.host}:{args.port}", mode="active-scoped")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ScopeViolation, ScopeConfigError) as exc:
        logger.error("Scope rejected: %s", exc)
        return EXIT_SCOPE_VIOLATION if isinstance(exc, ScopeViolation) else EXIT_INPUT_ERROR
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("Network/I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
