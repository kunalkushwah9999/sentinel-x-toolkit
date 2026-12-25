#!/usr/bin/env python3
"""Static password-hashing, plaintext comparison, and logging auditor (CWE-916 / CWE-208 / CWE-532).

Flags:
- Plaintext password equality (`user.password == input`, `password === stored`)
- Low bcrypt cost factor (`rounds=4..9` / `saltRounds = 4..9`) or PBKDF2 iterations `< 100000`
- Logging password variables (`logger.info(..., password)`)
- Fast unsalted hashing (`md5`/`sha1`/`sha256`) applied directly to password fields

Usage example:
    python3 scripts/13_web_api_elite/password_hash_timing_and_truncation_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Static heuristics only; never prints password literals.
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

TOOL_NAME = "password_hash_timing_and_truncation_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java", ".go"}

PLAIN_CMP_RE = re.compile(r"""\buser\.password\s*(?:===?|==)\s*(?!None\b|null\b|['"]{2})""")
WEAK_HASH_RE = re.compile(r"""\b(?:md5|sha1|sha256)\s*\([^;\n]*password""", re.I)
LOG_PW_RE = re.compile(r"""(?:logger\.\w+|logging\.\w+|console\.\w+|print)\s*\([^;\n]*\b(?:password|passwd|new_password|old_password)\b""", re.I)
BCRYPT_LOW_RE = re.compile(r"""(?:gensalt\s*\(\s*(?:rounds\s*=\s*)?([4-9])\s*\)|bcrypt\.hash(?:Sync)?\s*\([^,\n]+,\s*([4-9])\s*\))""", re.I)
PBKDF2_LOW_RE = re.compile(r"""pbkdf2_hmac\s*\([^,\n]+,[^,\n]+,[^,\n]+,\s*(\d[\d_]*)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if PLAIN_CMP_RE.search(line):
            findings.append(Finding("PW-PLAINTEXT-COMPARE", "Direct equality comparison on user.password detected", "critical", "potential", loc, "Suggests plaintext password storage or non-constant-time comparison (CWE-256/208).", "Hash passwords with Argon2id/bcrypt and verify using library constant-time check functions.", "CWE-256", "medium"))
        if WEAK_HASH_RE.search(line):
            findings.append(Finding("PW-FAST-UNSALTED-HASH", "Fast hash (MD5/SHA1/SHA256) applied to password value", "high", "potential", loc, "Fast hashes allow high-speed offline cracking (CWE-916).", "Use Argon2id (preferred), scrypt, or bcrypt (>= 12 rounds).", "CWE-916", "high"))
        if LOG_PW_RE.search(line):
            findings.append(Finding("PW-LOGGED-CREDENTIAL", "Password variable may be written to application logs", "high", "potential", loc, "Logging credentials exposes user passwords to log readers (CWE-532).", "Remove password fields from logs and add structured log redaction.", "CWE-532", "medium"))
        bm = BCRYPT_LOW_RE.search(line)
        if bm:
            cost = bm.group(1) or bm.group(2)
            findings.append(Finding("PW-BCRYPT-LOW-COST", f"bcrypt cost factor {cost} is below recommended >= 10–12", "medium", "potential", loc, "Low bcrypt rounds reduce brute-force resistance.", "Increase bcrypt cost to >= 12 (or migrate to Argon2id).", "CWE-916", "high"))
        pm = PBKDF2_LOW_RE.search(line)
        if pm and int(pm.group(1).replace("_", "")) < 100_000:
            findings.append(Finding("PW-PBKDF2-LOW-ITERS", f"PBKDF2 iteration count {pm.group(1)} is below modern baseline", "medium", "potential", loc, "OWASP recommends >= 600,000 iterations for PBKDF2-HMAC-SHA256.", "Increase iteration count or migrate to Argon2id.", "CWE-916", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check only; bcrypt 72-byte input truncation should be enforced before hashing."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for password hashing, comparison, and logging flaws.")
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
