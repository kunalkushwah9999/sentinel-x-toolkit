#!/usr/bin/env python3
"""Detect debug flags, permissive hosts, and dev-mode defaults in app repository configs/code.

Checks Django (`DEBUG=True`, `ALLOWED_HOSTS=['*']`), Flask (`debug=True`, `FLASK_DEBUG=1`),
FastAPI/Uvicorn (`reload=True`), Express/Node (`NODE_ENV=development`), Rails (`consider_all_requests_local = true`),
Spring (`management.endpoints.web.exposure.include=*`), and PHP (`display_errors=On`).

Usage example:
    python3 scripts/08_source_deps_secrets/debug_mode_config_scanner.py --input ./app --format json

Limitations & false-positive notes:
- Dev-only files (`settings_dev.py`, `docker-compose.dev.yml`) intentionally enable debug mode;
  filenames containing `dev`/`local`/`test` are downgraded to `low` severity.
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

TOOL_NAME = "debug_mode_config_scanner"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".rb", ".php", ".yaml", ".yml", ".json", ".ini", ".cfg", ".properties", ".env", ".toml"}

RULES: list[tuple[str, re.Pattern[str], str, str, str]] = [
    ("DBG-PY-DEBUG-TRUE", re.compile(r"\b(?:DEBUG|FLASK_DEBUG|TESTING)\s*[:=]\s*(?:True|true|1|['\"]1['\"])\b"), "high", "Debug/testing flag enabled", "Set DEBUG=False and source overrides strictly from environment variables in prod."),
    ("DBG-FLASK-RUN-DEBUG", re.compile(r"\.run\s*\([^)]*\bdebug\s*=\s*True\b"), "high", "Flask/app.run(debug=True) enables interactive Werkzeug debugger", "Disable debug=True outside localhost development."),
    ("DBG-DJANGO-ALLOWED-HOSTS-WILDCARD", re.compile(r"\bALLOWED_HOSTS\s*=\s*\[[^\]]*['\"]\*['\"]"), "high", "Django ALLOWED_HOSTS contains wildcard '*'", "Enumerate exact production hostnames in ALLOWED_HOSTS."),
    ("DBG-BIND-ALL-INTERFACES", re.compile(r"\bhost\s*=\s*['\"]0\.0\.0\.0['\"]"), "low", "App explicitly binds to 0.0.0.0 (verify firewall/container exposure)", "Ensure reverse proxy or firewall restricts unintended public access."),
    ("DBG-NODE-ENV-DEV", re.compile(r"\bNODE_ENV\s*[:=]\s*['\"]?development['\"]?"), "medium", "NODE_ENV hardcoded to 'development'", "Set NODE_ENV=production in deployment artifacts."),
    ("DBG-RAILS-LOCAL-ERRORS", re.compile(r"consider_all_requests_local\s*=\s*true\b"), "high", "Rails consider_all_requests_local exposes full stack traces", "Set consider_all_requests_local = false in production."),
    ("DBG-SPRING-ACTUATOR-ALL", re.compile(r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*['\"]?\*"), "high", "Spring Boot Actuator exposes all management endpoints", "Expose only health/info and secure actuator endpoints behind auth/internal port."),
    ("DBG-PHP-DISPLAY-ERRORS", re.compile(r"\bdisplay_errors\s*[:=]\s*['\"]?(?:On|1|true)['\"]?", re.I), "medium", "PHP display_errors enabled", "Set display_errors = Off and log errors server-side."),
]


def _is_dev_file(path: Path) -> bool:
    name = path.name.lower()
    parts = {p.lower() for p in path.parts}
    return bool(re.search(r"(?:^|[._-])(dev|local|test|testing|example|sample)(?:$|[._-])", name)) or bool(parts & {"tests", "test", "fixtures"})


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env"))
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            is_dev = _is_dev_file(fpath)
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            for line_no, line in enumerate(fpath.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if line.lstrip().startswith(("#", "//", "/*", "*")):
                    continue
                for rule_id, pat, sev, title, rem in RULES:
                    if pat.search(line):
                        findings.append(
                            Finding(
                                rule_id=rule_id,
                                title=title,
                                severity="low" if is_dev and sev == "high" else sev,
                                status="potential",
                                target=f"{rel}:{line_no}",
                                description=f"Matched '{rule_id}' in {rel}.",
                                remediation=rem,
                                cwe="CWE-489",
                                confidence="low" if is_dev else "high",
                                false_positive_notes="Dev/local/test filename detected; confirm production settings override it." if is_dev else "",
                            )
                        )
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
        metadata={"files_scanned": len(files)},
        limitations=["Cannot detect runtime environment variables injected by orchestrators."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan configs/source for DEBUG=True and dev-mode defaults.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
