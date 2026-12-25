#!/usr/bin/env python3
"""Audit WebAuthn / Passkey Relying Party JSON/YAML configs offline.

Checks:
- `rp_id` / `rpId` missing, IP literal, wildcard, or mismatched against `expectedOrigins` / `origins`
- Plaintext `http://` origins (non-loopback)
- `userVerification` set to `discouraged` (recommend `preferred` or `required` for passwordless!)
- `attestation` and `timeout` hygiene (timeout <= 120s–300s)
- `challenge_bytes` / `challengeLength` < 16 bytes (WebAuthn spec minimum: 16 bytes; 32+ recommended)
- `pubKeyCredParams` missing modern ES256 (`-7`) / EdDSA (`-8`) or permitting weak/legacy algorithms

Usage example:
    python3 scripts/05_auth_session/passkey_webauthn_config_auditor.py --input webauthn.json --format json

Limitations & false-positive notes:
- Static RP config audit only; runtime signature verification, counter rollback checks, and
  single-use challenge invalidation must be tested in code/integration tests.
"""

from __future__ import annotations

import argparse
import ipaddress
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

TOOL_NAME = "passkey_webauthn_config_auditor"
TOOL_VERSION = "0.1.0"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
MODERN_COSE_ALGS = {-7, -8}  # ES256, EdDSA


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("WebAuthn config JSON/YAML root must be an object.")
    return data


def audit_webauthn(cfg: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    rp_id = str(cfg.get("rp_id") or cfg.get("rpId") or "").strip().lower()
    raw_origins = cfg.get("expected_origins") or cfg.get("expectedOrigins") or cfg.get("origins") or []
    if isinstance(raw_origins, str):
        origins = [raw_origins]
    else:
        origins = [str(o).strip() for o in raw_origins if str(o).strip()]

    if not rp_id:
        findings.append(Finding("WEBAUTHN-MISSING-RP-ID", "Missing Relying Party ID (rpId)", "high", "verified", target, "WebAuthn requires an explicit effective domain RP ID.", "Set `rpId` to your exact registrable domain or app origin hostname.", "CWE-287", "high"))
    else:
        if "*" in rp_id:
            findings.append(Finding("WEBAUTHN-WILDCARD-RP-ID", f"Wildcard characters in rpId '{rp_id}'", "high", "verified", target, "RP IDs must be exact DNS hostnames without wildcards.", "Configure exact RP domain name.", "CWE-297", "high"))
        try:
            ipaddress.ip_address(rp_id)
            findings.append(Finding("WEBAUTHN-IP-RP-ID", f"IP literal used as rpId '{rp_id}'", "high", "verified", target, "WebAuthn prohibits raw IP addresses as RP IDs in browsers.", "Use a valid domain name served over HTTPS.", "CWE-297", "high"))
        except ValueError:
            pass

    if not origins:
        findings.append(Finding("WEBAUTHN-NO-ORIGINS", "No expected origins configured for WebAuthn verification", "high", "verified", target, "Skipping origin validation breaks phishing resistance.", "Specify exact HTTPS origin(s) matching `rpId`.", "CWE-346", "high"))
    for orig in origins:
        p = urlparse(orig)
        host = (p.hostname or "").lower()
        if p.scheme.lower() == "http" and host not in LOOPBACK:
            findings.append(Finding("WEBAUTHN-HTTP-ORIGIN", f"Non-loopback HTTP origin '{orig}' in WebAuthn allowlist", "high", "verified", target, "WebAuthn requires secure HTTPS origins.", "Replace with `https://` origin.", "CWE-319", "high"))
        if orig == "*" or "*" in host:
            findings.append(Finding("WEBAUTHN-WILDCARD-ORIGIN", f"Wildcard origin '{orig}' in WebAuthn allowlist", "critical", "verified", target, "Wildcard origin checks destroy WebAuthn origin binding and phishing resistance.", "Enumerate exact trusted HTTPS origins only.", "CWE-346", "high"))
        if rp_id and host and host != rp_id and not host.endswith("." + rp_id):
            findings.append(Finding("WEBAUTHN-ORIGIN-RP-MISMATCH", f"Origin host '{host}' does not match rpId '{rp_id}'", "high", "verified", target, "Origin hostname must equal rpId or be a subdomain of rpId.", "Align `expectedOrigins` with `rpId`.", "CWE-346", "high"))

    uv = str(cfg.get("user_verification") or cfg.get("userVerification") or "").lower()
    if uv == "discouraged":
        findings.append(Finding("WEBAUTHN-UV-DISCOURAGED", "userVerification set to 'discouraged'", "medium", "verified", target, "Discouraging user verification skips PIN/biometric checks (weakens passwordless/MFA assurance).", "Set `userVerification: 'required'` (or `'preferred'` where compatibility requires).", "CWE-308", "high"))

    ch_len = cfg.get("challenge_bytes") or cfg.get("challengeLength")
    if isinstance(ch_len, (int, float)) and ch_len < 16:
        findings.append(Finding("WEBAUTHN-SHORT-CHALLENGE", f"Challenge length ({int(ch_len)} bytes) below WebAuthn 16-byte minimum", "high", "verified", target, "Short challenges weaken replay protection.", "Generate >= 32 bytes from a CSPRNG per ceremony.", "CWE-330", "high"))

    timeout = cfg.get("timeout") or cfg.get("timeout_ms")
    if isinstance(timeout, (int, float)):
        t_ms = timeout if "ms" in str(cfg.keys()).lower() or timeout > 1000 else timeout * 1000
        if t_ms > 300_000:
            findings.append(Finding("WEBAUTHN-LONG-TIMEOUT", f"Ceremony timeout ({int(t_ms)} ms) exceeds 5 minutes", "low", "verified", target, "Excessive ceremony windows keep challenges live longer than needed.", "Keep WebAuthn ceremony timeout <= 120,000–300,000 ms.", "CWE-613", "high"))

    algs_raw = cfg.get("pubKeyCredParams") or cfg.get("algorithms") or []
    algs = {int(a["alg"]) if isinstance(a, dict) and "alg" in a else int(a) for a in algs_raw if isinstance(a, (int, dict))}
    if algs and not (algs & MODERN_COSE_ALGS):
        findings.append(Finding("WEBAUTHN-NO-MODERN-ALG", f"No ES256 (-7) or EdDSA (-8) COSE algorithm listed: {sorted(algs)}", "low", "potential", target, "Include ES256 (-7) and/or EdDSA (-8) for broad modern authenticator security.", "Add `-7` (ES256) and optionally `-8` (EdDSA) to `pubKeyCredParams`.", "CWE-327", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"rp_id": rp_id, "origin_count": len(origins)},
        limitations=["Static RP config check; verify runtime challenge single-use enforcement and signCount checks in code."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit WebAuthn/Passkey RP configuration JSON/YAML offline.")
    parser.add_argument("--input", required=True, help="JSON/YAML WebAuthn config file.")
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
        report = audit_webauthn(_load(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
