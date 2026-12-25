#!/usr/bin/env python3
"""Static auditor for password-change & MFA-disable session revocation (CWE-620 / CWE-613).

Checks Python/JS/TS/PHP/Ruby handlers mentioning `change_password`, `update_password`,
`disable_mfa`, or `remove_2fa`:
- Verifies handler checks current password / MFA step-up before applying credential change
- Verifies handler revokes/invalidates existing sessions or refresh tokens afterward

Usage example:
    python3 scripts/13_web_api_elite/password_change_session_revocation_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Cross-service event-driven session revocation (e.g., Kafka/Redis pubsub) may appear absent statically.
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

TOOL_NAME = "password_change_session_revocation_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java", ".go"}
CTX_RE = re.compile(r"(?:change_?password|update_?password|disable_?mfa|remove_?2fa|disable_?2fa)", re.I)
STEPUP_RE = re.compile(r"(?:current_?password|old_?password|check_?password|verify_?password|bcrypt\.compare|verify_?mfa|verify_?totp|reauth)", re.I)
REVOKE_RE = re.compile(r"(?:revoke|invalidate|logout_all|delete_sessions|token_version|session\.clear|cycle_key|regenerate)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    if not STEPUP_RE.search(content):
        findings.append(Finding("CRED-CHANGE-NO-STEPUP", "Password-change / MFA-disable module lacks visible current-credential verification", "high", "potential", rel, "Allowing password changes or MFA removal without verifying current password/MFA widens session-hijack ATO impact (CWE-620).", "Require current password and/or fresh MFA verification before sensitive credential changes.", "CWE-620", "medium"))
    if not REVOKE_RE.search(content):
        findings.append(Finding("CRED-CHANGE-NO-SESSION-REVOKE", "Password-change / MFA-disable module lacks visible session/token revocation", "medium", "potential", rel, "Leaving old sessions/refresh tokens valid after password change lets attackers retain access (CWE-613).", "Revoke all other sessions/refresh tokens and bump `token_version` after credential updates.", "CWE-613", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static module scan; async session revocation listeners are not traced."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit password-change and MFA-disable handlers for step-up and session revocation.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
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
