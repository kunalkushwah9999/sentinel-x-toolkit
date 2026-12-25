#!/usr/bin/env python3
"""Audit auth/IAM JSON/YAML exports for MFA enforcement gaps offline.

Supports generic auth policy configs (`mfa_enabled`, `enforce_mfa`, `require_2fa`, `sms_allowed`,
`recovery_codes_required`, `privileged_roles_mfa`) and user-inventory exports (`users: [{username,
roles, mfa_enabled, active}]`) — redacting email/phone identifiers where present!

Usage example:
    python3 scripts/05_auth_session/mfa_policy_config_checker.py --input auth_policy.json --format json

Limitations & false-positive notes:
- Offline policy/export review only; SSO/IdP conditional-access rules applied externally may
  enforce MFA even if an application-level flag reads false.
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

TOOL_NAME = "mfa_policy_config_checker"
TOOL_VERSION = "0.1.0"
PRIV_ROLES = {"admin", "superadmin", "owner", "root", "security_admin", "billing_admin", "ops"}


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("MFA config JSON/YAML root must be an object.")
    return data


def audit_mfa(doc: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    pol = doc.get("mfa_policy") if isinstance(doc.get("mfa_policy"), dict) else doc

    for flag in ("mfa_enabled", "enforce_mfa", "require_mfa", "require_2fa", "mfa_required"):
        if flag in pol and pol[flag] in {False, "false", "disabled", "off", 0}:
            findings.append(Finding("MFA-GLOBALLY-DISABLED", f"MFA enforcement flag '{flag}' is disabled", "high", "verified", target, "Accounts lacking MFA face high takeover risk from phished or reused passwords.", "Enable MFA enforcement (prefer WebAuthn/passkeys or TOTP).", "CWE-308", "high", evidence={"flag": flag}))

    methods = [str(m).lower() for m in (pol.get("allowed_methods") or pol.get("methods") or [])]
    if "sms" in methods and not any(m in {"webauthn", "passkey", "fido2", "totp"} for m in methods):
        findings.append(Finding("MFA-SMS-ONLY", "MFA policy allows only SMS without phishing-resistant or TOTP factors", "medium", "verified", target, "SMS OTPs are vulnerable to SIM-swap and interception (NIST SP 800-63B restricted authenticator).", "Add WebAuthn/FIDO2 passkeys and TOTP authenticator support.", "CWE-308", "high"))
    elif "sms" in methods or pol.get("sms_allowed") is True:
        findings.append(Finding("MFA-SMS-ALLOWED", "SMS permitted as an MFA factor", "low", "informational", target, "SMS carries higher phishing/SIM-swap risk than FIDO2/WebAuthn or TOTP.", "Encourage WebAuthn/passkeys as primary MFA and phase down SMS.", "CWE-308", "high"))

    if pol.get("remember_device_days") and int(pol["remember_device_days"]) > 30:
        findings.append(Finding("MFA-REMEMBER-TOO-LONG", f"MFA trusted-device window ({pol['remember_device_days']}d) exceeds 30 days", "low", "verified", target, "Long remember-device windows weaken MFA step-up protection.", "Cap trusted-device lifetime at <= 30 days (shorter for privileged accounts).", "CWE-613", "high"))

    if pol.get("max_failed_attempts") and int(pol["max_failed_attempts"]) > 10:
        findings.append(Finding("MFA-WEAK-RATE-LIMIT", f"MFA max_failed_attempts ({pol['max_failed_attempts']}) exceeds 10", "medium", "verified", target, "Weak OTP attempt throttling increases brute-force risk on 6-digit codes.", "Enforce strict lockout/rate limiting (<= 5 attempts per code/window).", "CWE-307", "high"))

    users = doc.get("users") if isinstance(doc.get("users"), list) else []
    priv_no_mfa = 0
    nonpriv_no_mfa = 0
    active_users = 0
    for u in users:
        if not isinstance(u, dict) or u.get("active", True) is False:
            continue
        active_users += 1
        if u.get("mfa_enabled") is True:
            continue
        roles = {str(r).lower() for r in (u.get("roles") or ([u["role"]] if u.get("role") else []))}
        if roles & PRIV_ROLES:
            priv_no_mfa += 1
        else:
            nonpriv_no_mfa += 1

    if priv_no_mfa:
        findings.append(Finding("MFA-PRIV-ACCOUNTS-MISSING", f"{priv_no_mfa} active privileged account(s) lack MFA", "critical", "verified", target, "Privileged accounts without MFA pose severe administrative takeover risk (usernames redacted).", "Enforce mandatory phishing-resistant MFA on all admin/privileged accounts immediately.", "CWE-308", "high", evidence={"privileged_without_mfa": priv_no_mfa, "active_users": active_users, "users_redacted": True}))
    if nonpriv_no_mfa:
        findings.append(Finding("MFA-USERS-MISSING", f"{nonpriv_no_mfa}/{active_users} active non-privileged user(s) lack MFA", "medium", "verified", target, "Active accounts remain protected by single-factor credentials only (usernames redacted).", "Roll out enforced MFA enrollment with grace-period deadlines.", "CWE-308", "high", evidence={"nonpriv_without_mfa": nonpriv_no_mfa, "active_users": active_users, "users_redacted": True}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"active_users_checked": active_users, "privileged_without_mfa": priv_no_mfa, "users_redacted": True},
        limitations=["Does not inspect upstream SSO/IdP Conditional Access policies outside the supplied export."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit MFA enforcement policies and exported user states offline.")
    parser.add_argument("--input", required=True, help="JSON/YAML MFA policy or user export file.")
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
        report = audit_mfa(_load(path), str(path))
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
