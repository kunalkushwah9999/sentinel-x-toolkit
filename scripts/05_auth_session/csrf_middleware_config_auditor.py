#!/usr/bin/env python3
"""Audit web framework configs and code for disabled CSRF protections or exempt routes.

Supports Python (Django, Flask-WTF, FastAPI), JavaScript/TypeScript (Express, Next/csurf),
Java (Spring Security), and Ruby on Rails configurations.

Usage example:
    python3 scripts/05_auth_session/csrf_middleware_config_auditor.py \
        --input ./app --format json --fail-on-findings

Limitations & false-positive notes:
- Stateless Bearer-token REST APIs may intentionally disable cookie-based CSRF middleware.
- Verify whether flagged endpoints accept ambient cookies (session/auth cookies).
"""

from __future__ import annotations

import argparse
import ast
import re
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

TOOL_NAME = "csrf_middleware_config_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".rb", ".yaml", ".yml", ".json", ".ini", ".env", ".properties", ".xml"}
MAX_FILE_BYTES = 1_500_000

RULES: list[tuple[str, re.Pattern[str], str, str, str, str]] = [
    (
        "CSRF-DJANGO-EXEMPT",
        re.compile(r"@csrf_exempt\b|\bcsrf_exempt\s*\("),
        "medium",
        "Django endpoint exempted from CSRF verification",
        "Confirm exemption is strictly for webhook endpoints authenticated via HMAC signatures or non-cookie Bearer tokens.",
        "May be intentional for signed webhooks or pure token APIs.",
    ),
    (
        "CSRF-DJANGO-MIDDLEWARE-DISABLED",
        re.compile(r"^\s*#.*CsrfViewMiddleware"),
        "high",
        "Django CsrfViewMiddleware appears commented out",
        "Re-enable 'django.middleware.csrf.CsrfViewMiddleware' in MIDDLEWARE.",
        "May be a documentation comment rather than an active settings.py list.",
    ),
    (
        "CSRF-DJANGO-COOKIE-INSECURE",
        re.compile(r"\bCSRF_COOKIE_SECURE\s*=\s*False\b"),
        "medium",
        "Django CSRF_COOKIE_SECURE disabled",
        "Set CSRF_COOKIE_SECURE = True in production HTTPS deployments.",
        "Acceptable only in local plain-HTTP development settings.",
    ),
    (
        "CSRF-DJANGO-TRUSTED-WILDCARD",
        re.compile(r"\bCSRF_TRUSTED_ORIGINS\s*=\s*\[[^\]]*\*"),
        "high",
        "Django CSRF_TRUSTED_ORIGINS contains wildcard pattern",
        "Restrict CSRF_TRUSTED_ORIGINS to explicit HTTPS origins without broad wildcards.",
        "",
    ),
    (
        "CSRF-FLASK-DISABLED",
        re.compile(r"\bWTF_CSRF_ENABLED\s*[:=]\s*(?:False|false|0)\b|\bCSRF_ENABLED\s*[:=]\s*(?:False|false|0)\b"),
        "high",
        "Flask-WTF CSRF protection explicitly disabled",
        "Enable WTF_CSRF_ENABLED = True for browser-facing apps using cookie sessions.",
        "Common in pytest test configs (TestingConfig); verify production config.",
    ),
    (
        "CSRF-FLASK-TIME-UNLIMITED",
        re.compile(r"\bWTF_CSRF_TIME_LIMIT\s*[:=]\s*None\b"),
        "low",
        "Flask-WTF CSRF token lifetime set to None (never expires)",
        "Use a bounded CSRF token expiration matching session lifetime.",
        "",
    ),
    (
        "CSRF-SPRING-DISABLED",
        re.compile(r"\.csrf\s*\(\s*\)\s*\.disable\s*\(|\.csrf\s*\(\s*[A-Za-z0-9_]+\s*->\s*[A-Za-z0-9_]+\.disable\s*\(\s*\)|AbstractHttpConfigurer::disable"),
        "high",
        "Spring Security CSRF protection disabled",
        "Keep CSRF enabled for cookie-authenticated endpoints; if stateless JWT API, ensure cookies are never used for auth.",
        "Frequently intentional for pure stateless Bearer-token microservices.",
    ),
    (
        "CSRF-RAILS-SKIP",
        re.compile(r"\bskip_before_action\s+:verify_authenticity_token\b|\bprotect_from_forgery\s+with:\s*:null_session\b"),
        "medium",
        "Rails CSRF authenticity check skipped or downgraded to :null_session",
        "Scope exemptions narrowly to token-authenticated APIs or signed webhooks.",
        "Using :null_session is standard for pure JSON API controllers without cookie auth.",
    ),
    (
        "CSRF-SAMESITE-NONE-CONFIG",
        re.compile(r"\b(?:CSRF_COOKIE_SAMESITE|SESSION_COOKIE_SAMESITE|sameSite)\s*[:=]\s*['\"]None['\"]", re.I),
        "medium",
        "Cookie SameSite set to 'None' (relies wholly on explicit CSRF tokens)",
        "Prefer SameSite='Lax' or 'Strict' unless cross-site embedding is required, and verify strong anti-CSRF tokens.",
        "Required for certain legitimate OIDC/SAML cross-site POST flows.",
    ),
    (
        "CSRF-NODE-IGNORE-METHODS-POST",
        re.compile(r"ignoreMethods\s*:\s*\[[^\]]*['\"](?:POST|PUT|PATCH|DELETE)['\"]", re.I),
        "high",
        "State-changing HTTP method added to CSRF ignoreMethods list",
        "Limit CSRF ignoreMethods strictly to safe idempotent methods (GET, HEAD, OPTIONS).",
        "",
    ),
    (
        "CSRF-GLOBAL-DISABLE-FLAG",
        re.compile(r"\b(?:csrf_protection|enable_csrf|check_csrf)\s*[:=]\s*(?:False|false|0|off|disabled)\b", re.I),
        "high",
        "Generic CSRF protection flag appears disabled",
        "Enable CSRF validation for all state-changing routes authenticating via cookies.",
        "Verify whether the service is strictly non-cookie API.",
    ),
]

DJANGO_SETTINGS_RE = re.compile(r"^\s*MIDDLEWARE\s*=", re.M)


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    out: list[Path] = []
    for item in sorted(path.rglob("*")):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file() and (item.suffix.lower() in SCAN_EXTS or item.name.startswith(".env")):
            out.append(item)
    return out


def _is_test_path(path: Path) -> bool:
    low = {p.lower() for p in path.parts}
    return bool(low & {"test", "tests", "__tests__", "spec", "fixtures"}) or path.name.lower().startswith("test_")


def _check_django_middleware_ast(content: str, rel_target: str) -> list[Finding]:
    """Verify Django MIDDLEWARE list actually contains CsrfViewMiddleware when defined."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if "MIDDLEWARE" in names and isinstance(node.value, (ast.List, ast.Tuple)):
                entries = [
                    elt.value for elt in node.value.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                ]
                if entries and not any("CsrfViewMiddleware" in e for e in entries):
                    findings.append(
                        Finding(
                            rule_id="CSRF-DJANGO-MIDDLEWARE-MISSING",
                            title="Django MIDDLEWARE list omits CsrfViewMiddleware",
                            severity="high",
                            status="potential",
                            target=f"{rel_target}:{node.lineno}",
                            description="A Django MIDDLEWARE definition was found without 'django.middleware.csrf.CsrfViewMiddleware'.",
                            remediation="Add 'django.middleware.csrf.CsrfViewMiddleware' unless this service uses zero cookie auth.",
                            cwe="CWE-352",
                            confidence="high",
                            evidence={"line": node.lineno, "middleware_count": len(entries)},
                            false_positive_notes="May be a base/partial settings module overridden in another file.",
                        )
                    )
    return findings


def scan_text(content: str, rel_target: str, suffix: str, is_test: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    if suffix == ".py" and DJANGO_SETTINGS_RE.search(content):
        findings.extend(_check_django_middleware_ast(content, rel_target))

    seen: set[tuple[str, int]] = set()
    for idx, line in enumerate(lines, 1):
        stripped = line.lstrip()
        # Allow Django commented-out middleware rule to inspect comments; skip comments for all other rules
        is_comment = stripped.startswith(("#", "//", "/*", "*"))
        for rule_id, pattern, severity, title, rem, fp in RULES:
            if rule_id == "CSRF-DJANGO-MIDDLEWARE-DISABLED":
                if not is_comment:
                    continue
            elif is_comment:
                continue
            if not pattern.search(line):
                continue
            if (rule_id, idx) in seen:
                continue
            seen.add((rule_id, idx))
            adj_sev = "low" if is_test and severity in ("high", "critical") else severity
            note = " ".join(p for p in (fp, "Located in test/fixture path." if is_test else "") if p)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=adj_sev,
                    status="potential",
                    target=f"{rel_target}:{idx}",
                    description=f"Pattern matched '{rule_id}' on line {idx}; verify cookie-based auth exposure.",
                    remediation=rem,
                    cwe="CWE-352",
                    confidence="low" if is_test else "medium",
                    evidence={"line": idx, "rule": rule_id},
                    false_positive_notes=note,
                )
            )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    skipped_large = 0
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(text, rel, fpath.suffix.lower(), is_test=_is_test_path(fpath)))
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files) - skipped_large,
            "skipped_large_files": skipped_large,
        },
        limitations=[
            "Static config inspection cannot prove whether an API accepts session cookies at runtime.",
            "Custom CSRF middleware implementations are not recognized as equivalent to built-in helpers.",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit web framework configs for disabled CSRF checks or exemptions.")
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
    sys.exit(main())
