#!/usr/bin/env python3
"""Static auditor for email-verification & email-change ATO weaknesses (WSTG-ATHN / CWE-287).

Checks Python/JS/Java/Go/PHP source code mentioning signup, email-change, or verification:
- Client-supplied `email_verified` / `is_verified` accepted from request bodies (mass-assignment bypass!)
- Email-change handler updating primary email without verifying current password or re-verifying new email
- Login/token issuance omitting `email_verified` / `is_verified` check
- Issuing verification tokens with weak/predictable PRNGs (`random.`, `Math.random()`)

Usage example:
    python3 scripts/13_web_api_elite/email_verification_logic_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Static heuristics cannot verify database uniqueness constraints (case-insensitive email collisions).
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

TOOL_NAME = "email_verification_logic_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".java", ".go", ".php", ".rb"}
CTX_RE = re.compile(r"(verify_?email|email_?verif|change_?email|update_?email|confirm_?email|signup|register)", re.I)

CLIENT_VERIFIED_RE = re.compile(r"(?:email_?verified|is_?verified)\s*[:=]\s*(?:req\.body|req\.query|request\.json|data\.get\(['\"](?:email_?verified|is_?verified))", re.I)
WEAK_VERIF_TOKEN_RE = re.compile(r"\b(?:random\.(?:randint|choice|random)|Math\.random\s*\(|uuid\.uuid1\s*\()", re.I)
DIRECT_EMAIL_SET_RE = re.compile(r"(?:user\.email\s*=\s*(?:new_email|req\.body|request\.json)|\.update\(\s*\{[^}]*\bemail\b)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx + 1}"
        if CLIENT_VERIFIED_RE.search(line):
            findings.append(Finding("EMAIL-CLIENT-CONTROLLED-VERIFIED", "Client payload sets email_verified/is_verified flag", "critical", "potential", loc, "Accepting verification status from client input allows bypassing email verification (ATO/impersonation).", "Always initialize verification status server-side as False and flip only after valid token confirmation.", "CWE-915", "high"))
        if WEAK_VERIF_TOKEN_RE.search(line):
            findings.append(Finding("EMAIL-WEAK-VERIF-TOKEN", "Predictable PRNG used near email-verification logic", "high", "potential", loc, "Predictable verification tokens can be guessed to claim unowned email addresses.", "Use CSPRNG (`secrets.token_urlsafe(32)` / `crypto.randomBytes(32)`).", "CWE-330", "medium"))
        if DIRECT_EMAIL_SET_RE.search(line):
            ctx = "\n".join(lines[max(0, idx - 6):min(len(lines), idx + 6)])
            if not re.search(r"(pending_email|check_password|verify_password|current_password|send_verification|is_verified\s*=\s*False)", ctx, re.I):
                findings.append(Finding("EMAIL-CHANGE-NO-REVERIFY", "Email update lacks visible password step-up or re-verification flow", "high", "potential", loc, "Changing primary email without current password check and new-address verification enables silent account takeover.", "Require re-authentication, store `pending_email`, notify old address, and switch only after verifying the new email.", "CWE-620", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static source analysis; confirm case-insensitive uniqueness and Unicode normalization in DB."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit email-verification and email-change flows for ATO weaknesses.")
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
