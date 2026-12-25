#!/usr/bin/env python3
"""Static MFA / OTP / TOTP security auditor (CWE-287 / CWE-330 / CWE-307).

Checks Python/JS/TS/Java/Go/PHP OTP & MFA source modules for high-impact ATO bugs:
- Predictable PRNG used for OTP generation (`random.randint`, `Math.random()`)
- Returning raw OTP code directly in HTTP API response
- Non-constant-time OTP comparison (`==`/`===`)
- Missing visible attempt lockout / rate-limiting (`attempts`, `max_attempts`, `limiter`, `lockout`)
- Missing visible OTP expiration check (`expir`, `ttl`, `valid_window`)

Usage example:
    python3 scripts/13_web_api_elite/mfa_totp_otp_code_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Static heuristics inspect files mentioning OTP/TOTP/MFA; verify gateway rate limits manually.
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

TOOL_NAME = "mfa_totp_otp_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".go", ".php", ".rb"}
CTX_RE = re.compile(r"(?:\botp\b|totp|mfa_code|verification_code|verify_otp|send_otp|2fa)", re.I)

WEAK_RNG_RE = re.compile(r"\b(?:random\.(?:randint|choice|randrange|random)|Math\.random\s*\()", re.I)
OTP_IN_RESP_RE = re.compile(r"""(?:return|jsonify|res\.json|res\.send)\s*\([^;\n]*\b(?:otp|otp_code|mfa_code)\b""", re.I)
NON_CONST_RE = re.compile(r"""\b(?:otp|otp_code|mfa_code|totp_code)\s*(?:===?|!==?)\s*""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if WEAK_RNG_RE.search(line):
            findings.append(Finding("MFA-WEAK-OTP-PRNG", "Predictable PRNG used to generate OTP/MFA code", "critical", "potential", loc, "Non-cryptographic PRNGs allow OTP prediction (CWE-330).", "Use `secrets.randbelow()` / `crypto.randomInt()` for OTP generation.", "CWE-330", "high"))
        if OTP_IN_RESP_RE.search(line):
            findings.append(Finding("MFA-OTP-RETURNED-IN-RESPONSE", "OTP code appears returned directly in API response", "critical", "potential", loc, "Returning OTP codes in HTTP responses completely bypasses second-factor verification.", "Deliver OTP solely out-of-band; never return OTP values in API payloads.", "CWE-287", "medium"))
        if NON_CONST_RE.search(line) and not re.search(r"(?:compare_digest|timingSafeEqual)", content):
            findings.append(Finding("MFA-OTP-NON-CONST-COMPARE", "OTP code compared with non-constant-time equality", "medium", "potential", loc, "Use constant-time comparison for secret verification tokens.", "Use `hmac.compare_digest()` / `crypto.timingSafeEqual()`.", "CWE-208", "medium"))
    if not re.search(r"(?:attempt|lockout|rate_?limit|rateLimit|limiter|retry|throttle)", content, re.I):
        findings.append(Finding("MFA-NO-ATTEMPT-LOCKOUT", "OTP/MFA module lacks visible retry lockout or rate limit", "high", "potential", rel, "Short numeric OTPs are trivially brute-forced without strict retry caps (CWE-307).", "Enforce <= 5 attempts per code/account plus temporary lockout and rate limiting.", "CWE-307", "medium"))
    if not re.search(r"(?:expir|\bttl\b|valid_window|max_age|timedelta)", content, re.I):
        findings.append(Finding("MFA-NO-EXPIRY-CHECK", "OTP/MFA module lacks visible short expiration window", "medium", "potential", rel, "Non-expiring OTP codes expand replay windows.", "Enforce short TTL (<= 5 minutes) and invalidate OTP immediately after use.", "CWE-613", "low"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check only; gateway lockout rules are outside local code."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static MFA/OTP/TOTP security auditor.")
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
