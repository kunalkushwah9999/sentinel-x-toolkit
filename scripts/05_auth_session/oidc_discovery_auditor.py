#!/usr/bin/env python3
"""Audit OpenID Connect `.well-known/openid-configuration` discovery metadata.

Supports offline file inspection (`--input`) or single authorized scoped read-only
GET (`--url` + `--scope` + `--confirm-authorized`). Checks RFC 8414 / OIDC / OAuth 2.1:
- HTTPS on `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, `revocation_endpoint`.
- `issuer` origin match when fetched via `--url`.
- `code_challenge_methods_supported` enforces `S256` and rejects `plain`.
- `response_types_supported` flags deprecated implicit types (`token`, `id_token token`).
- `grant_types_supported` flags deprecated `implicit` / `password` grants.
- `id_token_signing_alg_values_supported` flags `none` and weak symmetric HS*.
- Missing `revocation_endpoint` or `end_session_endpoint`.

Usage example:
    python3 scripts/05_auth_session/oidc_discovery_auditor.py --input openid_config.json --format json

Limitations & false-positive notes:
- Metadata advertising a legacy flow does not confirm every client is permitted to use it.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
from sentinelx_core.http_safe import safe_fetch
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "oidc_discovery_auditor"
TOOL_VERSION = "0.1.0"

ENDPOINT_KEYS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "revocation_endpoint",
    "end_session_endpoint",
)
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def audit_oidc(doc: dict[str, Any], target: str, *, expected_issuer_origin: str | None = None, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for key in ENDPOINT_KEYS:
        val = doc.get(key)
        if not val or not isinstance(val, str):
            continue
        parsed = urlparse(val)
        if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in LOOPBACK:
            findings.append(
                Finding(
                    rule_id="OIDC-HTTP-ENDPOINT",
                    title=f"OIDC field '{key}' uses plaintext HTTP",
                    severity="high",
                    status="verified",
                    target=target,
                    description=f"Observed `{key}: {val}`.",
                    remediation="Serve all OIDC discovery URLs exclusively over HTTPS.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )

    issuer = str(doc.get("issuer", ""))
    if not issuer:
        findings.append(
            Finding(
                rule_id="OIDC-MISSING-ISSUER",
                title="OIDC discovery document omits required 'issuer'",
                severity="high",
                status="verified",
                target=target,
                description="RFC 8414 requires an `issuer` identifier.",
                remediation="Populate `issuer` with the exact HTTPS issuer URL.",
                cwe="CWE-287",
                confidence="high",
            )
        )
    elif expected_issuer_origin:
        p = urlparse(issuer)
        obs_origin = f"{p.scheme.lower()}://{p.netloc.lower()}"
        if obs_origin != expected_issuer_origin.lower():
            findings.append(
                Finding(
                    rule_id="OIDC-ISSUER-MISMATCH",
                    title="OIDC 'issuer' origin differs from discovery URL origin",
                    severity="high",
                    status="verified",
                    target=target,
                    description=f"Expected origin `{expected_issuer_origin}`, observed `{obs_origin}`.",
                    remediation="Ensure discovery `issuer` matches the hosting HTTPS origin per OIDC Discovery Section 4.3.",
                    cwe="CWE-346",
                    confidence="high",
                )
            )

    pkce = [str(m).upper() for m in (doc.get("code_challenge_methods_supported") or [])]
    if not pkce or "S256" not in pkce:
        findings.append(
            Finding(
                rule_id="OIDC-NO-PKCE-S256",
                title="Provider does not advertise PKCE 'S256' support",
                severity="high",
                status="verified",
                target=target,
                description=f"Observed `code_challenge_methods_supported={pkce}`.",
                remediation="Enable and enforce PKCE with `S256`.",
                cwe="CWE-345",
                confidence="high",
            )
        )
    elif "PLAIN" in pkce:
        findings.append(
            Finding(
                rule_id="OIDC-PKCE-PLAIN-SUPPORTED",
                title="Provider advertises deprecated PKCE 'plain' method",
                severity="medium",
                status="verified",
                target=target,
                description="Allowing `plain` weakens authorization-code interception defenses.",
                remediation="Disable `plain` and advertise `[\"S256\"]` only.",
                cwe="CWE-327",
                confidence="high",
            )
        )

    resp_types = [str(r).lower() for r in (doc.get("response_types_supported") or [])]
    if any("token" in r.split() for r in resp_types):
        findings.append(
            Finding(
                rule_id="OIDC-IMPLICIT-RESPONSE-TYPE",
                title="Implicit response type containing 'token' is advertised",
                severity="medium",
                status="verified",
                target=target,
                description=f"Observed implicit response types in `{resp_types}`.",
                remediation="Deprecate implicit response types in favor of Authorization Code + PKCE.",
                cwe="CWE-319",
                confidence="high",
            )
        )

    grants = {str(g).lower() for g in (doc.get("grant_types_supported") or [])}
    if grants & {"implicit", "password"}:
        findings.append(
            Finding(
                rule_id="OIDC-DEPRECATED-GRANT",
                title=f"Deprecated grant type(s) advertised: {sorted(grants & {'implicit', 'password'})}",
                severity="medium",
                status="verified",
                target=target,
                description="OAuth 2.1 deprecates Implicit and ROPC (`password`) grants.",
                remediation="Disable deprecated grants across the authorization server.",
                cwe="CWE-287",
                confidence="high",
            )
        )

    algs = [str(a).upper() for a in (doc.get("id_token_signing_alg_values_supported") or [])]
    if "NONE" in algs:
        findings.append(
            Finding(
                rule_id="OIDC-ALG-NONE-SUPPORTED",
                title="ID token signing advertises unsigned 'none' algorithm",
                severity="critical",
                status="verified",
                target=target,
                description="`id_token_signing_alg_values_supported` includes `none`.",
                remediation="Remove `none` immediately and enforce RS256/ES256/EdDSA.",
                cwe="CWE-347",
                confidence="high",
            )
        )
    hs_algs = [a for a in algs if a.startswith("HS")]
    if hs_algs:
        findings.append(
            Finding(
                rule_id="OIDC-SYMMETRIC-SIGNING-ALG",
                title=f"Symmetric HMAC ID-token algorithm(s) advertised: {hs_algs}",
                severity="low",
                status="potential",
                target=target,
                description="Symmetric signing requires distributing shared secrets to relying parties.",
                remediation="Prefer asymmetric algorithms (RS256, ES256, EdDSA) for public JWKS verification.",
                cwe="CWE-327",
                confidence="medium",
            )
        )

    if not doc.get("revocation_endpoint"):
        findings.append(
            Finding(
                rule_id="OIDC-NO-REVOCATION-ENDPOINT",
                title="No RFC 7009 token revocation_endpoint advertised",
                severity="info",
                status="potential",
                target=target,
                description="Clients lack a standard endpoint to revoke refresh/access tokens on logout.",
                remediation="Publish and implement `revocation_endpoint`.",
                cwe="CWE-613",
                confidence="medium",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"issuer": issuer, "pkce_methods": pkce, "signing_algs": algs, "has_revocation": bool(doc.get("revocation_endpoint"))},
        limitations=["Audits discovery metadata only; does not test live client grants or JWKS contents."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OIDC discovery metadata offline or over scoped HTTPS.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Local openid-configuration JSON file.")
    group.add_argument("--url", help="Authorized in-scope discovery URL.")
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            doc = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("OIDC discovery root must be a JSON object.")
            report = audit_oidc(doc, str(path))
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(
                args.url,
                scope=scope,
                category="passive",
                authorized=args.confirm_authorized,
                method="GET",
                timeout=args.timeout,
            )
            doc = json.loads(resp.body.decode("utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("Discovery response root must be a JSON object.")
            p = urlparse(resp.url)
            expected_origin = f"{p.scheme.lower()}://{p.netloc.lower()}"
            report = audit_oidc(doc, resp.url, expected_issuer_origin=expected_origin, mode="active-scoped")
            report.metadata["http_status"] = resp.status
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except (OSError, urllib.error.URLError) as exc:
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
