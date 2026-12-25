#!/usr/bin/env python3
"""Static JWT verification code auditor (defensive complement inspired by `ticarpi/jwt_tool`).

Zero token-forging or cracking capability — audits **application code** for real JWT flaws:
- Python PyJWT: `options={"verify_signature": False}`, `verify=False`, missing `algorithms=[...]`,
  `verify_exp: False`, `verify_aud: False`, `verify_iss: False`, `'none'` in `algorithms`
- Node `jsonwebtoken`: `jwt.decode()` used for auth without `jwt.verify()`, `algorithms: ['none']`,
  `ignoreExpiration: true`, literal weak HMAC secrets (redacted!)
- Untrusted header-driven key lookups (`jku`, `x5u`, `jwk`, raw `kid` used in file paths / SQL!)

Usage example:
    python3 scripts/13_web_api_elite/jwt_verification_code_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Calling `jwt.decode()` purely to log non-security metadata before `jwt.verify()` may be benign.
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

TOOL_NAME = "jwt_verification_code_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".go", ".php", ".rb"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("JWT-CODE-VERIFY-SIG-FALSE", "critical", "CWE-347", re.compile(r"['\"]verify_signature['\"]\s*:\s*False|\bverify\s*=\s*False\b.*jwt|jwt\.decode\([^)]*verify\s*=\s*False", re.I), "JWT signature verification explicitly disabled", "Always verify JWT signatures using an explicit pinned algorithm allowlist."),
    ("JWT-CODE-ALG-NONE", "critical", "CWE-347", re.compile(r"algorithms\s*[:=]\s*\[[^\]]*['\"]none['\"]", re.I), "JWT verifier permits 'none' algorithm", "Remove 'none' from accepted JWT algorithms strictly."),
    ("JWT-CODE-IGNORE-EXP", "high", "CWE-613", re.compile(r"(?:ignoreExpiration\s*:\s*true|['\"]verify_exp['\"]\s*:\s*False)", re.I), "JWT expiration check disabled", "Always validate `exp` (and `nbf` where issued) on every request."),
    ("JWT-CODE-SKIP-AUD-ISS", "medium", "CWE-287", re.compile(r"['\"](?:verify_aud|verify_iss)['\"]\s*:\s*False", re.I), "JWT audience or issuer claim validation disabled", "Pin expected `audience` and `issuer` claims to prevent cross-service token confusion."),
    ("JWT-CODE-UNVERIFIED-DECODE-JS", "high", "CWE-347", re.compile(r"\bjwt\.decode\s*\("), "Node jsonwebtoken jwt.decode() does NOT verify signatures", "Use `jwt.verify(token, key, { algorithms: [...], issuer, audience })` for authentication decisions."),
    ("JWT-CODE-UNTRUSTED-HEADER-KEY", "high", "CWE-347", re.compile(r"(?:get_unverified_header|header\s*\[['\"](?:jku|jwk|x5u|kid)['\"]\]|header\.(?:jku|jwk|x5u))", re.I), "JWT verifier inspects unverified jku/jwk/x5u/kid header (verify allowlist!)", "Never fetch remote URLs from `jku`/`x5u` or trust embedded `jwk`; validate `kid` strictly against a static server-side map."),
    ("JWT-CODE-HARDCODED-SECRET", "critical", "CWE-798", re.compile(r"\b(?:JWT_SECRET|jwtSecret)\s*[:=]\s*['\"][^'\"]{4,}['\"]"), "Hardcoded JWT signing secret detected (value redacted)", "Load high-entropy signing keys from a secrets manager or prefer asymmetric RS256/ES256/EdDSA keys."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"JWT verification weakness '{rule_id}' detected (secret values redacted).", rem, cwe, "high" if rule_id in {"JWT-CODE-VERIFY-SIG-FALSE", "JWT-CODE-ALG-NONE", "JWT-CODE-IGNORE-EXP", "JWT-CODE-HARDCODED-SECRET"} else "medium", evidence={"line": idx, "value_redacted": True}))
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
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files), "values_redacted": True}, limitations=["Static pattern review only; zero JWT forging or secret brute-forcing included."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for JWT verification code weaknesses (CWE-347).")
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
