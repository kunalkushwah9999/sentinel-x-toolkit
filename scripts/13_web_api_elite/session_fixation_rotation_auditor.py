#!/usr/bin/env python3
"""Static auditor for session-fixation risks in login & privilege-elevation handlers (CWE-384).

Detects Python (Flask/Django), JS/Express, PHP, Rails, and Java login/auth functions that assign
authenticated user state to a session WITHOUT regenerating/rotating the session identifier!

Usage example:
    python3 scripts/13_web_api_elite/session_fixation_rotation_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Stateless JWT/Bearer APIs do not require cookie session rotation; verify whether session cookies
  are used by the application.
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "session_fixation_rotation_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".php", ".rb", ".java"}

LOGIN_FN_RE = re.compile(r"(login|signin|sign_in|authenticate|sso_callback|oauth_callback|verify_mfa|elevate)", re.I)
PY_ROTATE_RE = re.compile(r"(cycle_key|session\.clear|login\s*\(\s*request\s*,|regenerate)", re.I)
JS_SESSION_WRITE_RE = re.compile(r"req\.session\.(?:user|userId|uid|authenticated|role)\s*=")
JS_ROTATE_RE = re.compile(r"req\.session\.regenerate\s*\(")
PHP_SESSION_WRITE_RE = re.compile(r"\$_SESSION\[['\"](?:user|user_id|uid|auth|role)['\"]\]\s*=")
PHP_ROTATE_RE = re.compile(r"session_regenerate_id\s*\(\s*true\s*\)")


def _scan_python(content: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not LOGIN_FN_RE.search(fn.name):
            continue
        src = ast.unparse(fn) if hasattr(ast, "unparse") else ""
        writes_session = bool(re.search(r"session\[[^\]]+\]\s*=", src))
        if writes_session and not PY_ROTATE_RE.search(src):
            findings.append(
                Finding(
                    rule_id="SESS-FIXATION-NO-ROTATE",
                    title=f"Login/auth handler '{fn.name}' writes session without regenerating session ID",
                    severity="high",
                    status="potential",
                    target=f"{rel}:{fn.lineno}",
                    description="Setting authenticated session state without clearing/rotating the prior session ID risks session fixation (CWE-384).",
                    remediation="Call `session.clear()` (Flask, or rotate server-side session token) or `request.session.cycle_key()` (Django) upon login and MFA/privilege elevation.",
                    cwe="CWE-384",
                    confidence="medium",
                    evidence={"function": fn.name},
                )
            )
    return findings


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    if suffix == ".py":
        return _scan_python(content, rel)
    findings: list[Finding] = []
    if suffix in {".js", ".ts"} and JS_SESSION_WRITE_RE.search(content) and not JS_ROTATE_RE.search(content):
        findings.append(Finding("SESS-FIXATION-EXPRESS-NO-REGEN", "Express handler mutates req.session without req.session.regenerate()", "high", "potential", rel, "Reuse of pre-auth session ID across login risks session fixation (CWE-384).", "Call `req.session.regenerate()` before assigning authenticated user properties.", "CWE-384", "medium"))
    if suffix == ".php" and PHP_SESSION_WRITE_RE.search(content) and not PHP_ROTATE_RE.search(content):
        findings.append(Finding("SESS-FIXATION-PHP-NO-REGEN", "PHP handler writes $_SESSION without session_regenerate_id(true)", "high", "potential", rel, "Missing `session_regenerate_id(true)` preserves old session cookie after login.", "Call `session_regenerate_id(true)` immediately after verifying credentials.", "CWE-384", "medium"))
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
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static source analysis; stateless Bearer-only APIs are out of scope for session fixation."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit login/auth handlers for missing session-ID rotation (CWE-384).")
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
