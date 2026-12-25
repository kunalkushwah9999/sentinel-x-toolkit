#!/usr/bin/env python3
"""Offline structural security auditor for JSON Web Tokens (JWTs).

Inspects JWT header and payload metadata strictly offline — never cracks
secrets, never modifies/forges tokens, and redacts raw signature/token values.

Usage example:
    python3 scripts/05_auth_session/jwt_structure_auditor.py --file token.txt --format json

Limitations & false-positive notes:
- Signature verification is NOT performed without a provided public key/secret;
  this script audits structural configuration and claim hygiene only.
- Passing live production JWTs into files or CLI args is discouraged; use
  redacted/synthetic lab tokens (prefer `--file` or `--stdin` over `--token`).
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import time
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

TOOL_NAME = "jwt_structure_auditor"
TOOL_VERSION = "0.1.0"

RECOMMENDED_ALGS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EDDSA", "HS256", "HS384", "HS512"}
PII_CLAIM_KEYS = {"password", "passwd", "secret", "ssn", "credit_card", "card_number", "cvv", "private_key", "api_key"}


def _b64url_json(segment: str, label: str) -> dict[str, Any]:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Failed to decode JWT {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JWT {label} must decode to a JSON object.")
    return data


def audit_jwt(token: str, *, target: str = "jwt-input", max_ttl_seconds: int = 86400, now_ts: int | None = None) -> ToolReport:
    started = utc_now_iso()
    cleaned = token.strip()
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    parts = cleaned.split(".")
    if len(parts) != 3:
        raise ValueError(f"Expected 3 dot-separated JWS segments, got {len(parts)} (JWE 5-part tokens not parsed).")

    header = _b64url_json(parts[0], "header")
    payload = _b64url_json(parts[1], "payload")
    sig_present = bool(parts[2].strip())
    now = int(now_ts if now_ts is not None else time.time())
    findings: list[Finding] = []

    alg = str(header.get("alg", ""))
    alg_upper = alg.upper()

    if not alg:
        findings.append(
            Finding(
                rule_id="JWT-MISSING-ALG",
                title="JWT header missing 'alg' claim",
                severity="high",
                status="verified",
                target=target,
                description="Header does not declare a signing algorithm.",
                remediation="Require an explicit allowlisted signing algorithm (e.g., ES256 or RS256).",
                cwe="CWE-347",
                confidence="high",
            )
        )
    elif alg_upper == "NONE":
        findings.append(
            Finding(
                rule_id="JWT-ALG-NONE",
                title="JWT uses unsigned 'alg: none'",
                severity="critical",
                status="verified",
                target=target,
                description="Unsigned JWTs provide no integrity protection against tampering.",
                remediation="Reject `alg: none` unconditionally on the server and enforce asymmetric signing.",
                cwe="CWE-347",
                confidence="high",
            )
        )
    elif alg_upper not in RECOMMENDED_ALGS:
        findings.append(
            Finding(
                rule_id="JWT-NONSTANDARD-ALG",
                title=f"JWT uses unrecognized algorithm '{alg}'",
                severity="medium",
                status="potential",
                target=target,
                description=f"Algorithm {alg!r} is outside standard recommended JWS algorithms.",
                remediation="Use well-supported JWS algorithms (ES256, RS256, EdDSA, or strong HS256+).",
                cwe="CWE-327",
                confidence="medium",
            )
        )
    elif alg_upper.startswith("HS"):
        findings.append(
            Finding(
                rule_id="JWT-SYMMETRIC-ALG",
                title=f"JWT uses symmetric HMAC algorithm ({alg})",
                severity="info",
                status="verified",
                target=target,
                description="Symmetric HS* keys must be shared with every verifier and kept >=256 bits with strict algorithm pinning.",
                remediation="Ensure key strength >=256 bits and prevent algorithm-confusion acceptance; prefer RS256/ES256 across services.",
                cwe="CWE-327",
                confidence="medium",
                false_positive_notes="HS256 is acceptable for single-issuer/single-verifier systems with strong CSPRNG keys.",
            )
        )

    if not sig_present:
        findings.append(
            Finding(
                rule_id="JWT-EMPTY-SIGNATURE",
                title="JWT signature segment is empty",
                severity="critical",
                status="verified",
                target=target,
                description="Third JWS segment is blank.",
                remediation="Reject tokens without valid cryptographic signatures.",
                cwe="CWE-347",
                confidence="high",
            )
        )

    for hdr_param in ("jku", "x5u"):
        if hdr_param in header:
            findings.append(
                Finding(
                    rule_id=f"JWT-HEADER-{hdr_param.upper()}",
                    title=f"JWT header contains external key URL parameter '{hdr_param}'",
                    severity="high",
                    status="potential",
                    target=target,
                    description=f"Trusting untrusted `{hdr_param}` URLs risks SSRF or attacker-controlled key fetching.",
                    remediation="Ignore caller-supplied key URLs and pin trusted JWKS endpoints server-side.",
                    cwe="CWE-347",
                    confidence="high",
                    evidence={hdr_param: str(header[hdr_param])},
                )
            )

    if "jwk" in header:
        findings.append(
            Finding(
                rule_id="JWT-EMBEDDED-JWK",
                title="JWT header embeds a 'jwk' public key",
                severity="medium",
                status="potential",
                target=target,
                description="Verifiers must never blindly trust embedded JWK keys inside an unverified token header.",
                remediation="Validate signatures solely against pre-configured trusted keys or pinned JWKS.",
                cwe="CWE-347",
                confidence="high",
            )
        )

    if "kid" in header:
        kid = str(header["kid"])
        if any(tok in kid for tok in ("/", "\\", "..", ";", "'", "\"")):
            findings.append(
                Finding(
                    rule_id="JWT-SUSPICIOUS-KID",
                    title="JWT 'kid' header contains unusual path/meta characters",
                    severity="medium",
                    status="potential",
                    target=target,
                    description="Key IDs containing path or delimiter characters warrant strict allowlist review.",
                    remediation="Treat `kid` as an opaque lookup key against an allowlist map; never construct file paths or SQL from it.",
                    cwe="CWE-20",
                    confidence="medium",
                    evidence={"kid": kid},
                )
            )

    for req_claim in ("exp", "iss", "aud"):
        if req_claim not in payload:
            findings.append(
                Finding(
                    rule_id=f"JWT-MISSING-{req_claim.upper()}",
                    title=f"JWT payload missing '{req_claim}' claim",
                    severity="medium" if req_claim == "exp" else "low",
                    status="verified",
                    target=target,
                    description=f"Missing `{req_claim}` increases replay or cross-service token confusion risk.",
                    remediation=f"Include and strictly validate the `{req_claim}` claim on all tokens.",
                    cwe="CWE-613" if req_claim == "exp" else "CWE-287",
                    confidence="high",
                )
            )

    exp = payload.get("exp")
    iat = payload.get("iat")
    if isinstance(exp, (int, float)):
        if exp < now:
            findings.append(
                Finding(
                    rule_id="JWT-EXPIRED",
                    title="JWT token is expired",
                    severity="info",
                    status="verified",
                    target=target,
                    description="The token's `exp` timestamp is in the past; confirm the API rejects it.",
                    remediation="Validate `exp` with bounded clock skew (e.g., <=60s).",
                    cwe="CWE-613",
                    confidence="high",
                )
            )
        if isinstance(iat, (int, float)) and (exp - iat) > max_ttl_seconds:
            findings.append(
                Finding(
                    rule_id="JWT-LONG-LIFETIME",
                    title=f"JWT lifetime exceeds {max_ttl_seconds}s ({int(exp - iat)}s)",
                    severity="low",
                    status="verified",
                    target=target,
                    description="Long-lived bearer tokens expand exposure if leaked.",
                    remediation="Use short-lived access tokens paired with rotating refresh tokens.",
                    cwe="CWE-613",
                    confidence="high",
                    evidence={"ttl_seconds": int(exp - iat), "threshold_seconds": max_ttl_seconds},
                )
            )

    sensitive_keys = sorted(k for k in payload.keys() if k.lower() in PII_CLAIM_KEYS)
    if sensitive_keys:
        findings.append(
            Finding(
                rule_id="JWT-SENSITIVE-CLAIMS",
                title="JWT payload contains sensitive-looking claim key(s)",
                severity="high",
                status="potential",
                target=target,
                description=f"JWT payloads are base64url-encoded (readable, not encrypted). Keys found: {sensitive_keys}.",
                remediation="Remove secrets/sensitive PII from JWT payloads or use JWE / opaque server-side sessions.",
                cwe="CWE-312",
                confidence="high",
                evidence={"keys": sensitive_keys},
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
            "header": header,
            "claim_keys": sorted(payload.keys()),
            "signature_present": sig_present,
            "signature_length": len(parts[2]),
            "redacted": True,
        },
        limitations=[
            "Does not verify cryptographic signature validity (offline structural check only).",
            "Does not brute-force or test HMAC secrets.",
            "Payload claim values are withheld from output to avoid leaking PII/tokens.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit JWT structure and claims offline without forging/cracking.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", help="Path to a file containing a single JWT.")
    group.add_argument("--stdin", action="store_true", help="Read JWT from stdin.")
    group.add_argument("--token", help="Inline JWT (prefer --file/--stdin for real tokens).")
    parser.add_argument("--max-ttl-seconds", type=int, default=86400, help="Max expected access-token TTL in seconds.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.file:
            path = Path(args.file)
            if not path.is_file():
                logger.error("Token file not found: %s", path)
                return EXIT_INPUT_ERROR
            token = path.read_text(encoding="utf-8")
            target = str(path)
        elif args.stdin:
            token = sys.stdin.read()
            target = "stdin"
        else:
            token = args.token
            target = "cli-token"
        report = audit_jwt(token, target=target, max_ttl_seconds=args.max_ttl_seconds)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid JWT input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
