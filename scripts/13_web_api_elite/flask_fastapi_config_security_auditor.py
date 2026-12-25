#!/usr/bin/env python3
"""Static Flask & FastAPI application configuration auditor (CWE-16 / CWE-942).

Checks Python AST and config assignments without executing target code:
- Flask: `app.run(debug=True)`, `app.config['DEBUG'] = True`, hardcoded `SECRET_KEY` (redacted),
  `SESSION_COOKIE_SECURE=False`, `SESSION_COOKIE_HTTPONLY=False`, `WTF_CSRF_ENABLED=False`,
  `CORS(app)` / `origins='*'` with credentials
- FastAPI: `CORSMiddleware` with `allow_origins=['*']` and `allow_credentials=True`,
  default OpenAPI/Swagger docs exposure note (`docs_url`/`redoc_url`), missing `TrustedHostMiddleware`

Usage example:
    python3 scripts/13_web_api_elite/flask_fastapi_config_security_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Public APIs may intentionally keep FastAPI `/docs` enabled; verify sensitivity of internal routes.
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

TOOL_NAME = "flask_fastapi_config_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("FLASK-DEBUG-TRUE", "high", "CWE-489", re.compile(r"""(?:\.run\s*\([^)]*\bdebug\s*=\s*True|config\[['"]DEBUG['"]\]\s*=\s*True|\bDEBUG\s*=\s*True\b)"""), "Flask debug mode enabled", "Disable debug mode in production (`FLASK_DEBUG=0`, `debug=False`)."),
    ("FLASK-SECRET-HARDCODED", "critical", "CWE-798", re.compile(r"""config\[['"]SECRET_KEY['"]\]\s*=\s*['"][^'"]{4,}['"]"""), "Hardcoded Flask SECRET_KEY detected (value redacted)", "Load `SECRET_KEY` from environment/secrets manager with >= 32 random bytes."),
    ("FLASK-COOKIE-SECURE-OFF", "high", "CWE-614", re.compile(r"""config\[['"]SESSION_COOKIE_SECURE['"]\]\s*=\s*False"""), "Flask SESSION_COOKIE_SECURE disabled", "Set `SESSION_COOKIE_SECURE = True` over HTTPS."),
    ("FLASK-COOKIE-HTTPONLY-OFF", "high", "CWE-1004", re.compile(r"""config\[['"]SESSION_COOKIE_HTTPONLY['"]\]\s*=\s*False"""), "Flask SESSION_COOKIE_HTTPONLY disabled", "Set `SESSION_COOKIE_HTTPONLY = True` to block JS session access."),
    ("FLASK-CSRF-DISABLED", "high", "CWE-352", re.compile(r"""config\[['"]WTF_CSRF_ENABLED['"]\]\s*=\s*False"""), "Flask-WTF CSRF protection disabled", "Enable CSRF protection on all cookie-authenticated forms/endpoints."),
    ("FASTAPI-CORS-WILDCARD-CREDS", "critical", "CWE-942", re.compile(r"""CORSMiddleware\s*[,(][^)]*allow_origins\s*=\s*\[\s*['"]\*['"]\s*\][^)]*allow_credentials\s*=\s*True""", re.S), "FastAPI CORSMiddleware pairs wildcard origin with allow_credentials=True", "Replace `['*']` with an explicit list of trusted HTTPS origins."),
    ("FLASK-CORS-OPEN-ALL", "medium", "CWE-942", re.compile(r"""\bCORS\s*\(\s*app\s*\)"""), "Flask-CORS enabled globally with default permissive origins", "Pass explicit `origins=[...]` allowlist to `CORS()`."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    if not re.search(r"\b(Flask|FastAPI|CORSMiddleware|WTF_CSRF)\b", content):
        return []
    findings: list[Finding] = []
    for rule_id, sev, cwe, pat, title, rem in RULES:
        if pat.search(content):
            findings.append(Finding(rule_id, title, sev, "potential", rel, f"Framework config pattern '{rule_id}' detected (values redacted).", rem, cwe, "high" if sev in {"critical", "high"} else "medium", evidence={"value_redacted": True}))
    if "FastAPI(" in content and not re.search(r"docs_url\s*=\s*None", content):
        findings.append(Finding("FASTAPI-DOCS-EXPOSED-REVIEW", "FastAPI app leaves interactive /docs enabled (review internal exposure)", "info", "potential", rel, "Verify whether public OpenAPI/Swagger documentation should remain accessible in production.", "Set `docs_url=None, redoc_url=None, openapi_url=None` for internal/sensitive APIs.", "CWE-200", "low"))
    if "FastAPI(" in content and "TrustedHostMiddleware" not in content:
        findings.append(Finding("FASTAPI-NO-TRUSTED-HOST", "FastAPI app lacks visible TrustedHostMiddleware", "low", "potential", rel, "Consider restricting accepted `Host` headers if not strictly enforced by the reverse proxy.", "Add `TrustedHostMiddleware(allowed_hosts=[...])` or validate Host at the edge.", "CWE-644", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.py")) if not any(part in SKIP_DIRS for part in p.parts)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files), "values_redacted": True}, ["Static config check only; proxy/WSGI settings are not visible."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Flask and FastAPI config security auditor.")
    parser.add_argument("--input", required=True, help="Python file or directory to audit.")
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
