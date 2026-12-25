#!/usr/bin/env python3
"""Static Keycloak / Auth0 / OIDC client JSON configuration auditor (CWE-287/601/319).

Inspects exported realm/client JSON files (never echoes client secrets!):
- `sslRequired: "none"` (plaintext HTTP SSO!)
- Wildcard `redirectUris` (`"*"` or trailing `/*`) or `webOrigins: ["*"]`
- `implicitFlowEnabled: true` or `directAccessGrantsEnabled: true` (ROPC password grant)
- `publicClient: true` lacking `pkce.code.challenge.method: "S256"`

Usage example:
    python3 scripts/13_web_api_elite/keycloak_auth0_oidc_config_auditor.py --input client.json --format json

Limitations & false-positive notes:
- Offline config export audit only; verify live tenant policies separately.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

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

TOOL_NAME = "keycloak_auth0_oidc_config_auditor"
TOOL_VERSION = "0.1.0"


def _audit_client(c: dict[str, Any], target: str) -> list[Finding]:
    cid = str(c.get("clientId") or c.get("name") or target)
    findings: list[Finding] = []
    redirects = [str(u) for u in (c.get("redirectUris") or c.get("callbacks") or [])]
    if any(u == "*" or u.endswith("/*") for u in redirects):
        findings.append(Finding("OIDC-CFG-WILDCARD-REDIRECT", f"Client '{cid}' allows wildcard redirect URI", "high", "verified", cid, "Wildcard redirect URIs enable open-redirect token/code theft (CWE-601).", "Pin exact HTTPS callback URIs.", "CWE-601", "high"))
    origins = [str(o) for o in (c.get("webOrigins") or [])]
    if "*" in origins:
        findings.append(Finding("OIDC-CFG-WILDCARD-WEBORIGIN", f"Client '{cid}' permits wildcard webOrigins '*'", "medium", "verified", cid, "Wildcard CORS origins widen cross-origin token exposure.", "Specify explicit HTTPS origins.", "CWE-942", "high"))
    if c.get("implicitFlowEnabled") is True:
        findings.append(Finding("OIDC-CFG-IMPLICIT-ON", f"Client '{cid}' enables deprecated implicit flow", "high", "verified", cid, "Implicit grant exposes tokens in browser URL fragments (RFC 9700).", "Disable implicit flow and use Authorization Code + PKCE (S256).", "CWE-287", "high"))
    if c.get("directAccessGrantsEnabled") is True:
        findings.append(Finding("OIDC-CFG-ROPC-ON", f"Client '{cid}' enables directAccessGrants (ROPC password grant)", "medium", "verified", cid, "ROPC grant bypasses SSO/MFA browser controls (RFC 9700).", "Disable direct access grants unless strictly required for legacy migration.", "CWE-287", "high"))
    attrs = c.get("attributes") or {}
    if c.get("publicClient") is True and str(attrs.get("pkce.code.challenge.method") or "").upper() != "S256":
        findings.append(Finding("OIDC-CFG-PUBLIC-NO-PKCE", f"Public client '{cid}' omits mandatory PKCE S256", "high", "verified", cid, "Public clients without PKCE are exposed to authorization-code interception.", "Set `pkce.code.challenge.method` to `S256`.", "CWE-345", "high"))
    return findings


def audit_data(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    if str(data.get("sslRequired") or "").lower() == "none":
        findings.append(Finding("OIDC-CFG-SSL-NONE", "Realm sets sslRequired='none' (plaintext HTTP allowed)", "critical", "verified", target, "Allows transmitting credentials/tokens over unencrypted HTTP.", "Set `sslRequired` to `all` or `external`.", "CWE-319", "high"))
    clients = data.get("clients") if isinstance(data.get("clients"), list) else [data]
    for c in clients:
        if isinstance(c, dict):
            findings.extend(_audit_client(c, target))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-oidc-config", target, started, utc_now_iso(), findings, {"clients_checked": len(clients), "values_redacted": True}, ["Offline config audit only; client secrets are never emitted."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Keycloak/Auth0/OIDC realm and client JSON exports offline.")
    parser.add_argument("--input", required=True, help="JSON config export file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object.")
        report = audit_data(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
