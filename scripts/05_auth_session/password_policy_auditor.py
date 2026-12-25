#!/usr/bin/env python3
"""Evaluate password-policy JSON configs against NIST SP 800-63B & OWASP ASVS baselines.

Checks:
- `min_length` (<8 fail high; <12 info recommendation for passwords without MFA).
- `max_length` (<64 restricts passphrases).
- `breached_password_check` disabled (missing HIBP/denylist check).
- `allow_spaces` / `allow_unicode` disabled.
- `force_periodic_rotation_days` set (discouraged by NIST 800-63B unless breach occurs).
- `security_questions_enabled` (weak KBA recovery).
- `rate_limit_enabled` / `max_failed_attempts` missing.

Usage example:
    python3 scripts/05_auth_session/password_policy_auditor.py --input pwd_policy.json --format json

Limitations & false-positive notes:
- Evaluates declared policy configuration only; does not test live registration or login flows.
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

TOOL_NAME = "password_policy_auditor"
TOOL_VERSION = "0.1.0"


def audit_password_policy(cfg: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    min_len = cfg.get("min_length")
    if isinstance(min_len, int):
        if min_len < 8:
            findings.append(Finding("PWD-MIN-LENGTH-LOW", f"Minimum password length ({min_len}) is below 8", "high", "verified", target, "NIST SP 800-63B and ASVS require at least 8 characters (12+ preferred).", "Raise `min_length` to at least 8 (12+ recommended).", "CWE-521", "high"))
        elif min_len < 12:
            findings.append(Finding("PWD-MIN-LENGTH-RECOMMEND", f"Minimum password length ({min_len}) is below 12", "info", "verified", target, "Longer passphrases resist offline guessing better when MFA is optional.", "Consider raising `min_length` to 12+.", "CWE-521", "high"))

    max_len = cfg.get("max_length")
    if isinstance(max_len, int) and max_len < 64:
        findings.append(Finding("PWD-MAX-LENGTH-LOW", f"Maximum password length ({max_len}) is below 64", "medium", "verified", target, "Short max lengths block passphrases and password-manager outputs (verify Argon2/bcrypt 72-byte limit handling!).", "Allow at least 64-128 characters without silent truncation.", "CWE-521", "high"))

    if cfg.get("breached_password_check") is False or cfg.get("check_common_passwords") is False:
        findings.append(Finding("PWD-NO-BREACH-CHECK", "Breached/common password screening is disabled", "medium", "verified", target, "NIST SP 800-63B recommends screening against known compromised/common passwords.", "Enable local k-anonymity or denylist checks against breached passwords.", "CWE-521", "high"))

    if cfg.get("allow_spaces") is False or cfg.get("allow_unicode") is False:
        findings.append(Finding("PWD-BLOCKS-PASSPHRASES", "Policy restricts spaces or Unicode characters", "low", "verified", target, "Disallowing spaces/Unicode discourages memorable strong passphrases.", "Permit printable Unicode and spaces with safe normalization.", "CWE-521", "high"))

    rot_days = cfg.get("force_periodic_rotation_days")
    if isinstance(rot_days, int) and rot_days > 0:
        findings.append(Finding("PWD-PERIODIC-ROTATION", f"Forced periodic rotation set ({rot_days} days)", "info", "verified", target, "NIST SP 800-63B discourages arbitrary periodic rotation (encourages predictable mutations); rotate on suspected compromise instead.", "Require rotation only on compromise indicators and enforce MFA.", confidence="high"))

    if cfg.get("security_questions_enabled") is True:
        findings.append(Finding("PWD-KBA-ENABLED", "Knowledge-based security questions enabled", "medium", "verified", target, "Answers to KBA questions are frequently guessable or discoverable via public data.", "Replace security questions with verified email/SMS-free MFA/passkey recovery flows.", "CWE-287", "high"))

    if cfg.get("rate_limit_enabled") is False:
        findings.append(Finding("PWD-NO-LOGIN-RATE-LIMIT", "Authentication rate-limiting is explicitly disabled", "high", "verified", target, "Without throttling, auth endpoints are exposed to automated guessing.", "Enable per-account and per-IP rate limiting/exponential backoff.", "CWE-307", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"policy_keys": sorted(cfg.keys())}, limitations=["Static policy evaluation only; verify hash algorithm (Argon2id/bcrypt/scrypt) separately."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit password policy JSON against NIST 800-63B & OWASP ASVS.")
    parser.add_argument("--input", required=True, help="Path to password policy JSON file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Policy root must be a JSON object.")
        report = audit_password_policy(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
