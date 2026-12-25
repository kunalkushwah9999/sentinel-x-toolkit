#!/usr/bin/env python3
"""Audit JSON Web Key Set (JWKS) files offline for key-hygiene issues.

Safety guarantee:
- Redacts any symmetric `k` or private-key parameters (`d`, `p`, `q`, `dp`, `dq`, `qi`).

Usage example:
    python3 scripts/05_auth_session/jwks_key_policy_auditor.py --input jwks.json --format json

Limitations & false-positive notes:
- Offline structural audit only; does not validate live key rotation schedules or
  certificate chains inside `x5c`.
"""

from __future__ import annotations

import argparse
import base64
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

TOOL_NAME = "jwks_key_policy_auditor"
TOOL_VERSION = "0.1.0"

PRIVATE_PARAMS = ("d", "p", "q", "dp", "dq", "qi", "oth")
SAFE_CURVES = {"P-256", "P-384", "P-521", "ED25519", "ED448", "X25519", "X448"}


def _rsa_modulus_bits(n_b64: str) -> int:
    padded = n_b64 + "=" * (-len(n_b64) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return int.from_bytes(raw, "big").bit_length()


def audit_jwks(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    keys = data.get("keys")
    if not isinstance(keys, list):
        raise ValueError("JWKS JSON must contain a 'keys' array.")

    findings: list[Finding] = []
    seen_kids: set[str] = set()
    summary_keys: list[dict[str, Any]] = []

    for idx, key in enumerate(keys, 1):
        if not isinstance(key, dict):
            raise ValueError(f"JWK entry #{idx} must be an object.")
        kid = key.get("kid")
        kty = str(key.get("kty", "")).upper()
        alg = str(key.get("alg", ""))
        use = str(key.get("use", ""))
        k_target = f"{target}[kid={kid or f'#{idx}'}]"

        summary_keys.append({"kid": kid, "kty": kty, "alg": alg or None, "use": use or None, "crv": key.get("crv")})

        if not kid:
            findings.append(
                Finding(
                    rule_id="JWKS-MISSING-KID",
                    title="JWK entry missing 'kid' identifier",
                    severity="low",
                    status="verified",
                    target=k_target,
                    description="Missing `kid` complicates safe key rotation and unambiguous key selection.",
                    remediation="Assign a unique `kid` to every published key.",
                    cwe="CWE-320",
                    confidence="high",
                )
            )
        else:
            if str(kid) in seen_kids:
                findings.append(
                    Finding(
                        rule_id="JWKS-DUPLICATE-KID",
                        title=f"Duplicate JWK 'kid' value: '{kid}'",
                        severity="medium",
                        status="verified",
                        target=k_target,
                        description="Multiple keys share the same `kid`, creating verification ambiguity.",
                        remediation="Ensure every key in a JWKS carries a unique `kid`.",
                        cwe="CWE-347",
                        confidence="high",
                    )
                )
            seen_kids.add(str(kid))

        if kty == "OCT" or "k" in key:
            findings.append(
                Finding(
                    rule_id="JWKS-SYMMETRIC-KEY-EXPOSED",
                    title="Symmetric key (kty=oct) present in JWKS",
                    severity="critical",
                    status="verified",
                    target=k_target,
                    description="JWKS endpoints are typically public; symmetric keys must never be published (value redacted).",
                    remediation="Remove symmetric keys immediately, rotate compromised secrets, and publish only public asymmetric keys.",
                    cwe="CWE-321",
                    confidence="high",
                )
            )

        leaked_priv = [p for p in PRIVATE_PARAMS if p in key]
        if leaked_priv:
            findings.append(
                Finding(
                    rule_id="JWKS-PRIVATE-KEY-MATERIAL",
                    title="Private asymmetric key parameter(s) present in JWKS",
                    severity="critical",
                    status="verified",
                    target=k_target,
                    description=f"Detected private JWK field(s): {leaked_priv} (values redacted).",
                    remediation="Rotate the keypair immediately and publish only public key parameters.",
                    cwe="CWE-321",
                    confidence="high",
                )
            )

        if kty == "RSA" and "n" in key:
            try:
                bits = _rsa_modulus_bits(str(key["n"]))
                if bits < 2048:
                    findings.append(
                        Finding(
                            rule_id="JWKS-WEAK-RSA-KEY",
                            title=f"RSA key modulus too small ({bits} bits)",
                            severity="high",
                            status="verified",
                            target=k_target,
                            description="RSA keys below 2048 bits fall below modern security baselines.",
                            remediation="Rotate to RSA >=2048 bits or EC P-256 / Ed25519.",
                            cwe="CWE-326",
                            confidence="high",
                        )
                    )
            except Exception:
                findings.append(
                    Finding(
                        rule_id="JWKS-MALFORMED-RSA-MODULUS",
                        title="Could not decode RSA modulus 'n'",
                        severity="medium",
                        status="verified",
                        target=k_target,
                        description="Malformed base64url modulus in RSA JWK.",
                        remediation="Regenerate and validate JWKS output.",
                        cwe="CWE-20",
                        confidence="high",
                    )
                )

        if kty in {"EC", "OKP"}:
            crv = str(key.get("crv", "")).upper()
            if crv and crv not in SAFE_CURVES:
                findings.append(
                    Finding(
                        rule_id="JWKS-UNEXPECTED-CURVE",
                        title=f"Non-standard or weak elliptic curve '{key.get('crv')}'",
                        severity="medium",
                        status="potential",
                        target=k_target,
                        description="Verify curve security strength matches RFC 7518 / modern guidelines.",
                        remediation="Prefer P-256, P-384, or Ed25519.",
                        cwe="CWE-327",
                        confidence="medium",
                    )
                )

        if alg.lower() == "none":
            findings.append(
                Finding(
                    rule_id="JWKS-ALG-NONE",
                    title="JWK specifies 'alg: none'",
                    severity="critical",
                    status="verified",
                    target=k_target,
                    description="Unsigned algorithm declared in key set.",
                    remediation="Remove `alg: none` and enforce explicit strong algorithms.",
                    cwe="CWE-347",
                    confidence="high",
                )
            )
        elif not alg:
            findings.append(
                Finding(
                    rule_id="JWKS-MISSING-ALG",
                    title="JWK omits 'alg' attribute",
                    severity="info",
                    status="potential",
                    target=k_target,
                    description="Pinning `alg` reduces ambiguity during JWT signature verification.",
                    remediation="Specify an explicit `alg` (e.g., RS256, ES256, EdDSA).",
                    cwe="CWE-347",
                    confidence="medium",
                )
            )

        if not use:
            findings.append(
                Finding(
                    rule_id="JWKS-MISSING-USE",
                    title="JWK omits 'use' attribute (sig/enc)",
                    severity="info",
                    status="potential",
                    target=k_target,
                    description="Omitting `use` allows confusion between signing and encryption keys.",
                    remediation="Set `use: \"sig\"` or `use: \"enc\"` explicitly.",
                    cwe="CWE-320",
                    confidence="medium",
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
        metadata={"key_count": len(keys), "keys": summary_keys, "secrets_redacted": True},
        limitations=[
            "Does not validate X.509 certificate chains inside `x5c` or live endpoint caching headers.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit JWKS JSON files offline.")
    parser.add_argument("--input", required=True, help="Path to JWKS JSON file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("JWKS file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JWKS root must be a JSON object.")
        report = audit_jwks(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JWKS input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
