#!/usr/bin/env python3
"""Static auditor for password-reset & account-recovery flows (OWASP WSTG-ATHN / ATO defense).

Checks Python/JS/Java/Go/PHP source code for high-impact Account Takeover bugs:
- Predictable reset token generation (`random.`, `Math.random()`, `uuid1`, `md5(email`, timestamp)
- Reset URLs constructed from untrusted `Host` / `X-Forwarded-Host` request headers (reset-link poisoning!)
- Reset endpoints missing visible expiry checks or single-use token invalidation/deletion
- Reset endpoints returning reset tokens directly in HTTP JSON responses
- Non-constant-time token comparison (`==`/`===`)

Usage example:
    python3 scripts/13_web_api_elite/password_reset_flow_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Static heuristics target functions/files mentioning password-reset keywords; verify cross-file
  token stores manually.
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

TOOL_NAME = "password_reset_flow_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".java", ".go", ".php", ".rb"}
RESET_CTX_RE = re.compile(r"(reset_?password|forgot_?password|password_?reset|recovery_?token|reset_?token)", re.I)

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("RESET-PREDICTABLE-TOKEN", "critical", "CWE-330", re.compile(r"\b(?:random\.(?:randint|choice|choices|random)|Math\.random\s*\(|uuid\.uuid1\s*\(|md5\s*\([^)]*email|sha1\s*\([^)]*email|time\.time\s*\(\)|Date\.now\s*\(\))", re.I), "Predictable password-reset token generator detected", "Generate reset tokens with >= 32 bytes from a CSPRNG (`secrets.token_urlsafe(32)`, `crypto.randomBytes(32)`) and store only a SHA-256 hash."),
    ("RESET-HOST-HEADER-URL", "high", "CWE-640", re.compile(r"(?:request\.host|req\.headers\.host|req\.get\(['\"]host['\"]\)|x-forwarded-host|\$_SERVER\[['\"]HTTP_HOST['\"]\])", re.I), "Reset link may use untrusted Host/X-Forwarded-Host header", "Construct reset URLs strictly from a hardcoded canonical server configuration origin (e.g., `APP_BASE_URL`)."),
    ("RESET-TOKEN-IN-RESPONSE", "critical", "CWE-640", re.compile(r"(?:return|jsonify|res\.json|res\.send)\s*\([^;\n]*(?:reset_?token|reset_?link|recovery_?token)", re.I), "Password-reset token/link appears returned in HTTP response", "Deliver reset links solely out-of-band via verified email; never return reset tokens in API responses."),
    ("RESET-NON-CONSTANT-COMPARE", "medium", "CWE-208", re.compile(r"\breset_?token\s*(?:==|===)\s*", re.I), "Reset token compared with non-constant-time equality operator", "Use `hmac.compare_digest()` / `crypto.timingSafeEqual()` over hashed tokens."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    if not RESET_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx + 1}", f"Password-reset ATO risk pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx + 1}))

    if not re.search(r"(?:expir|\bttl\b|max_age|timedelta|created_at)", content, re.I):
        findings.append(Finding("RESET-NO-EXPIRY-CHECK", "Password-reset module lacks visible token expiration check", "medium", "potential", rel, "Non-expiring reset links remain exploitable indefinitely if leaked.", "Enforce short TTL (<= 30–60 minutes) for reset tokens.", "CWE-640", "low"))
    if not re.search(r"(?:delete|invalidat|revok|consum|single_use|mark_used|pop\(|\bused\b)", content, re.I):
        findings.append(Finding("RESET-NO-INVALIDATION", "Password-reset module lacks visible single-use invalidation", "medium", "potential", rel, "Reusable reset tokens allow repeated account takeover.", "Invalidate reset token atomically on first successful use and revoke active sessions.", "CWE-640", "low"))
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
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static source analysis; confirm email-enumeration parity and rate limiting during authorized testing."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit password-reset and recovery code for ATO risks (CWE-640).")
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
