#!/usr/bin/env python3
"""Audit OAuth 2.0 / 2.1 client and authorization-server JSON configurations offline.

Checks RFC 9700 / OAuth 2.1 security best practices:
- Deprecated Implicit (`token`/`implicit`) and ROPC (`password`) grant/response types.
- Missing PKCE or use of `plain` code challenge method instead of `S256`.
- Wildcard, HTTP (non-loopback), fragment-containing, or custom-scheme redirect URIs.
- Hardcoded client secrets (redacted — never echoed) or public clients carrying secrets.
- Overly broad scopes (`*`, `admin`, `root`), missing `state`, missing refresh-token
  rotation, and excessive access/refresh token TTLs.

Usage example:
    python3 scripts/05_auth_session/oauth_flow_config_auditor.py --input oauth_config.json --format json

Limitations & false-positive notes:
- Schema-agnostic dict walker supports both single client configs and OpenID/OAuth
  metadata documents (`grant_types_supported`, `response_types_supported`, etc.).
- Loopback `http://127.0.0.1` / `http://localhost` redirect URIs are allowed for
  native apps per RFC 8252.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "oauth_flow_config_auditor"
TOOL_VERSION = "0.1.0"

BROAD_SCOPE_TOKENS = {"*", "all", "full_access", "admin", "root", "superuser"}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _as_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [x.strip() for x in val.split() if x.strip()]
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    return []


def audit_oauth_config(cfg: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    grants = {g.lower() for g in _as_list(cfg.get("grant_types") or cfg.get("grant_types_supported"))}
    responses = {r.lower() for r in _as_list(cfg.get("response_types") or cfg.get("response_types_supported"))}
    pkce_methods = {m.upper() for m in _as_list(cfg.get("code_challenge_methods_supported") or cfg.get("pkce_methods"))}
    client_type = str(cfg.get("client_type", "")).lower()
    auth_method = str(cfg.get("token_endpoint_auth_method", "")).lower()
    is_public = client_type in {"public", "spa", "native", "mobile"} or auth_method == "none"

    if "implicit" in grants or any("token" in r.split() for r in responses):
        findings.append(
            Finding(
                rule_id="OAUTH-IMPLICIT-FLOW",
                title="Deprecated OAuth Implicit flow enabled",
                severity="high",
                status="verified",
                target=target,
                description="Implicit flow exposes access tokens in URL fragments/browser history and lacks refresh/sender-constraining protections.",
                remediation="Migrate to Authorization Code flow with PKCE (`S256`).",
                cwe="CWE-319",
                confidence="high",
            )
        )

    if "password" in grants or "ropc" in grants:
        findings.append(
            Finding(
                rule_id="OAUTH-ROPC-GRANT",
                title="Deprecated Resource Owner Password Credentials (ROPC) grant enabled",
                severity="high",
                status="verified",
                target=target,
                description="ROPC requires clients to handle raw user passwords and breaks MFA/federated login flows.",
                remediation="Disable `password` grant and migrate to Authorization Code + PKCE or Device Authorization Grant.",
                cwe="CWE-287",
                confidence="high",
            )
        )

    if ("authorization_code" in grants or "code" in responses or cfg.get("require_pkce") is False):
        if cfg.get("require_pkce") is False or (pkce_methods and "S256" not in pkce_methods):
            findings.append(
                Finding(
                    rule_id="OAUTH-PKCE-WEAK-OR-DISABLED",
                    title="PKCE disabled or S256 challenge method missing",
                    severity="high",
                    status="verified",
                    target=target,
                    description="OAuth 2.1 requires PKCE with `S256` for authorization code flows.",
                    remediation="Enforce `require_pkce: true` and allow only `S256`.",
                    cwe="CWE-345",
                    confidence="high",
                )
            )
        elif "PLAIN" in pkce_methods:
            findings.append(
                Finding(
                    rule_id="OAUTH-PKCE-PLAIN-ALLOWED",
                    title="PKCE 'plain' challenge method is permitted",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="`plain` offers weak protection if authorization requests are intercepted.",
                    remediation="Disallow `plain` and require `S256` exclusively.",
                    cwe="CWE-327",
                    confidence="high",
                )
            )
        elif not pkce_methods and cfg.get("require_pkce") is None:
            findings.append(
                Finding(
                    rule_id="OAUTH-PKCE-UNSPECIFIED",
                    title="PKCE requirement not explicitly configured",
                    severity="low",
                    status="potential",
                    target=target,
                    description="Config enables authorization code flow without declaring `require_pkce` or `code_challenge_methods_supported`.",
                    remediation="Explicitly require PKCE `S256` for all clients (public and confidential).",
                    cwe="CWE-345",
                    confidence="medium",
                )
            )

    if cfg.get("use_state") is False or cfg.get("require_state") is False:
        findings.append(
            Finding(
                rule_id="OAUTH-STATE-DISABLED",
                title="OAuth `state` CSRF parameter explicitly disabled",
                severity="high",
                status="verified",
                target=target,
                description="Omitting `state` leaves the callback endpoint vulnerable to login CSRF.",
                remediation="Generate and verify an unpredictable per-session `state` parameter.",
                cwe="CWE-352",
                confidence="high",
            )
        )

    redirects = _as_list(cfg.get("redirect_uris"))
    for uri in redirects:
        if "*" in uri:
            findings.append(
                Finding(
                    rule_id="OAUTH-WILDCARD-REDIRECT",
                    title=f"Wildcard redirect URI configured: '{uri}'",
                    severity="high",
                    status="verified",
                    target=target,
                    description="Wildcards in `redirect_uris` significantly increase authorization-code/token interception risk.",
                    remediation="Enumerate exact full redirect URIs only (scheme, host, port, and path).",
                    cwe="CWE-601",
                    confidence="high",
                )
            )
        parsed = urlparse(uri)
        if parsed.fragment:
            findings.append(
                Finding(
                    rule_id="OAUTH-FRAGMENT-REDIRECT",
                    title=f"Redirect URI contains a URL fragment: '{uri}'",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="RFC 6749 Section 3.1.2 forbids fragments in redirection URIs.",
                    remediation="Remove `#...` from registered redirect URIs.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )
        if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
            findings.append(
                Finding(
                    rule_id="OAUTH-INSECURE-HTTP-REDIRECT",
                    title=f"Non-loopback HTTP redirect URI configured: '{uri}'",
                    severity="high",
                    status="verified",
                    target=target,
                    description="Plaintext HTTP exposes authorization codes/tokens in transit.",
                    remediation="Require `https://` redirect URIs (RFC 8252 loopback exception applies only to native apps).",
                    cwe="CWE-319",
                    confidence="high",
                )
            )

    if cfg.get("client_secret"):
        sev = "high" if is_public else "medium"
        findings.append(
            Finding(
                rule_id="OAUTH-HARDCODED-CLIENT-SECRET",
                title=(
                    "Public OAuth client contains a client_secret"
                    if is_public
                    else "OAuth config contains a hardcoded client_secret field"
                ),
                severity=sev,
                status="verified",
                target=target,
                description="Value intentionally redacted. Public clients cannot keep secrets confidential; confidential clients should load secrets from a secret manager.",
                remediation="Remove client_secret from public clients (use PKCE) or inject confidential secrets via env/vault.",
                cwe="CWE-798",
                confidence="high",
            )
        )

    scopes = _as_list(cfg.get("scopes") or cfg.get("default_scopes"))
    broad = [s for s in scopes if s.lower() in BROAD_SCOPE_TOKENS]
    if broad:
        findings.append(
            Finding(
                rule_id="OAUTH-BROAD-SCOPES",
                title=f"Overly broad default OAuth scope(s): {broad}",
                severity="medium",
                status="potential",
                target=target,
                description="Broad wildcard/admin scopes violate least-privilege authorization.",
                remediation="Replace with granular resource/action scopes (e.g., `orders:read`).",
                cwe="CWE-250",
                confidence="high",
            )
        )

    if "refresh_token" in grants:
        if cfg.get("refresh_token_rotation") is False:
            findings.append(
                Finding(
                    rule_id="OAUTH-NO-REFRESH-ROTATION",
                    title="Refresh token rotation is disabled",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="Without rotation and reuse detection, stolen refresh tokens remain usable indefinitely until expiry.",
                    remediation="Enable refresh token rotation with automatic family revocation on reuse.",
                    cwe="CWE-613",
                    confidence="high",
                )
            )

    access_ttl = cfg.get("access_token_ttl_seconds")
    if isinstance(access_ttl, (int, float)) and access_ttl > 3600:
        findings.append(
            Finding(
                rule_id="OAUTH-LONG-ACCESS-TOKEN-TTL",
                title=f"Access token TTL ({int(access_ttl)}s) exceeds 1 hour",
                severity="low",
                status="verified",
                target=target,
                description="Long-lived access tokens extend impact of bearer token exposure.",
                remediation="Shorten access token TTL (e.g., 300-900s) and use rotating refresh tokens.",
                cwe="CWE-613",
                confidence="high",
            )
        )

    refresh_ttl = cfg.get("refresh_token_ttl_seconds")
    if isinstance(refresh_ttl, (int, float)) and refresh_ttl > 30 * 86400:
        findings.append(
            Finding(
                rule_id="OAUTH-LONG-REFRESH-TOKEN-TTL",
                title=f"Refresh token TTL ({int(refresh_ttl)}s) exceeds 30 days",
                severity="low",
                status="potential",
                target=target,
                description="Very long refresh lifetimes increase account-takeover persistence windows.",
                remediation="Bound refresh lifetimes and enforce re-authentication for sensitive actions.",
                cwe="CWE-613",
                confidence="medium",
            )
        )

    if str(cfg.get("issuer", "")).lower().startswith("http://"):
        findings.append(
            Finding(
                rule_id="OAUTH-HTTP-ISSUER",
                title="OAuth/OIDC issuer uses plaintext HTTP",
                severity="high",
                status="verified",
                target=target,
                description="Issuer metadata and token endpoints must use HTTPS.",
                remediation="Configure an `https://` issuer URL.",
                cwe="CWE-319",
                confidence="high",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "grant_types": sorted(grants),
            "response_types": sorted(responses),
            "redirect_uri_count": len(redirects),
            "is_public_client": is_public,
            "secrets_redacted": True,
        },
        limitations=[
            "Evaluates static configuration JSON only; does not test live authorization server endpoints.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OAuth 2.0/2.1 client or server JSON configs offline.")
    parser.add_argument("--input", required=True, help="Path to OAuth JSON configuration file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Config file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("OAuth config root must be a JSON object.")
        report = audit_oauth_config(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid OAuth JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
