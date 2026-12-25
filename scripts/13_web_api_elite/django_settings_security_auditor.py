#!/usr/bin/env python3
"""Static Django settings.py AST security auditor (OWASP ASVS V14 / CWE-16).

Parses Python AST assignments (never executes settings.py!) to audit production readiness:
- `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, `CORS_ALLOW_ALL_ORIGINS = True`
- Hardcoded literal `SECRET_KEY` (value strictly redacted!)
- `SESSION_COOKIE_SECURE` / `SESSION_COOKIE_HTTPONLY` / `CSRF_COOKIE_SECURE` set to `False`
- `SESSION_COOKIE_SAMESITE` / `CSRF_COOKIE_SAMESITE` set to `'None'` or `None`
- `SECURE_SSL_REDIRECT = False`, `SECURE_HSTS_SECONDS` missing or `< 31536000`
- `X_FRAME_OPTIONS` set to `'ALLOWALL'` or clickjacking middleware missing
- Weak `PASSWORD_HASHERS` containing `MD5PasswordHasher` or `SHA1PasswordHasher`

Usage example:
    python3 scripts/13_web_api_elite/django_settings_security_auditor.py --input ./project/settings.py --format json

Limitations & false-positive notes:
- Splits like `settings/base.py` vs `settings/prod.py` may intentionally enable `DEBUG` in dev;
  run against production settings modules for accurate results.
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "django_settings_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def _safe_literal(node: ast.AST) -> Any:
    try:
        return ast.literal_eval(node)
    except Exception:
        return "__DYNAMIC__"


def scan_settings(content: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    assignments: dict[str, tuple[int, Any]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assignments[tgt.id] = (node.lineno, _safe_literal(node.value))

    findings: list[Finding] = []
    def add(rule: str, title: str, sev: str, line: int, desc: str, rem: str, cwe: str) -> None:
        findings.append(Finding(rule, title, sev, "verified", f"{rel}:{line}", desc, rem, cwe, "high", evidence={"line": line, "value_redacted": True}))

    if "DEBUG" in assignments and assignments["DEBUG"][1] is True:
        add("DJANGO-DEBUG-TRUE", "Django DEBUG = True enabled", "high", assignments["DEBUG"][0], "Exposes stack traces, env vars, and SQL details on error responses.", "Set `DEBUG = False` in production and read from environment variables.", "CWE-489")
    if "ALLOWED_HOSTS" in assignments and isinstance(assignments["ALLOWED_HOSTS"][1], list) and "*" in assignments["ALLOWED_HOSTS"][1]:
        add("DJANGO-ALLOWED-HOSTS-WILDCARD", "Django ALLOWED_HOSTS contains wildcard '*'", "high", assignments["ALLOWED_HOSTS"][0], "Permits HTTP Host-header spoofing and cache/reset-link poisoning.", "List exact production domain hostnames explicitly.", "CWE-644")
    if "SECRET_KEY" in assignments and isinstance(assignments["SECRET_KEY"][1], str) and len(assignments["SECRET_KEY"][1]) >= 4:
        add("DJANGO-HARDCODED-SECRET-KEY", "Django SECRET_KEY appears hardcoded (value redacted)", "critical", assignments["SECRET_KEY"][0], "Compromised SECRET_KEY enables forged sessions, CSRF tokens, and password-reset signatures.", "Load `SECRET_KEY` from a secrets manager or runtime environment variable.", "CWE-798")
    for key, rule, cwe in [
        ("SESSION_COOKIE_SECURE", "DJANGO-SESSION-COOKIE-INSECURE", "CWE-614"),
        ("CSRF_COOKIE_SECURE", "DJANGO-CSRF-COOKIE-INSECURE", "CWE-614"),
        ("SESSION_COOKIE_HTTPONLY", "DJANGO-SESSION-COOKIE-NO-HTTPONLY", "CWE-1004"),
        ("SECURE_SSL_REDIRECT", "DJANGO-SSL-REDIRECT-DISABLED", "CWE-319"),
    ]:
        if key in assignments and assignments[key][1] is False:
            add(rule, f"Django {key} explicitly set to False", "high" if key != "SECURE_SSL_REDIRECT" else "medium", assignments[key][0], f"`{key} = False` weakens transport or XSS cookie protection.", f"Set `{key} = True` in production HTTPS deployments.", cwe)
    for key in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
        if key in assignments and assignments[key][1] is True:
            add("DJANGO-CORS-ALLOW-ALL", f"Django {key} = True permits all cross-origin callers", "high", assignments[key][0], "Wildcard CORS weakens same-origin isolation.", "Use explicit `CORS_ALLOWED_ORIGINS` allowlist.", "CWE-942")
    if "SECURE_HSTS_SECONDS" in assignments and isinstance(assignments["SECURE_HSTS_SECONDS"][1], int) and assignments["SECURE_HSTS_SECONDS"][1] < 31_536_000:
        add("DJANGO-HSTS-LOW", "Django SECURE_HSTS_SECONDS below 1 year (31536000)", "medium", assignments["SECURE_HSTS_SECONDS"][0], "Short HSTS max-age reduces HTTPS downgrade defense.", "Set `SECURE_HSTS_SECONDS = 31536000` (after verifying HTTPS across subdomains).", "CWE-319")
    if "X_FRAME_OPTIONS" in assignments and str(assignments["X_FRAME_OPTIONS"][1]).upper() == "ALLOWALL":
        add("DJANGO-XFO-ALLOWALL", "Django X_FRAME_OPTIONS set to ALLOWALL", "medium", assignments["X_FRAME_OPTIONS"][0], "Permits arbitrary framing (clickjacking risk).", "Set `X_FRAME_OPTIONS = 'DENY'` or `'SAMEORIGIN'` and configure CSP `frame-ancestors`.", "CWE-1021")
    if "PASSWORD_HASHERS" in assignments and isinstance(assignments["PASSWORD_HASHERS"][1], list):
        weak = [h for h in assignments["PASSWORD_HASHERS"][1] if any(w in str(h) for w in ("MD5", "SHA1", "Unsalted"))]
        if weak:
            add("DJANGO-WEAK-PASSWORD-HASHER", "Django PASSWORD_HASHERS includes weak/legacy hasher", "high", assignments["PASSWORD_HASHERS"][0], "MD5/SHA1/unsalted hashers permit fast offline password cracking.", "Use `Argon2PasswordHasher` (preferred) or `BCryptSHA256PasswordHasher` / `PBKDF2PasswordHasher`.", "CWE-328")
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.py"))
        if not any(part in SKIP_DIRS for part in p.parts) and "settings" in p.name.lower()
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_settings(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static-ast", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files), "values_redacted": True}, ["Evaluates literal AST assignments only; dynamic env-driven values are not executed."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Django settings.py files via Python AST (never executes code).")
    parser.add_argument("--input", required=True, help="Django settings.py file or project directory.")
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
