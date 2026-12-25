#!/usr/bin/env python3
"""Static PHP & Laravel web security auditor (CWE-502/89/79/78/489).

Flags high-impact PHP/Laravel vulnerabilities offline:
- `unserialize(`, `eval(`, `create_function(`, `extract($_GET|$_POST|$_REQUEST)`
- Laravel raw SQL with interpolated variables: `DB::raw("...$")`, `->whereRaw("...$")`
- Blade unescaped output `{!! ... !!}` (XSS sink review)
- OS command execution (`shell_exec`, `system`, `passthru`, `exec`) referencing superglobals
- `APP_DEBUG=true` and `supports_credentials => true` with `allowed_origins => ['*']`

Usage example:
    python3 scripts/13_web_api_elite/php_laravel_web_security_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static regex scan; verify sanitization and prepared bindings manually.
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

TOOL_NAME = "php_laravel_web_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "vendor", "node_modules", "storage", "__pycache__"}
SCAN_EXTS = {".php", ".env", ".phtml"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("PHP-UNSERIALIZE", "critical", "CWE-502", re.compile(r"\bunserialize\s*\("), "PHP unserialize() call detected (POP-chain/RCE risk)", "Use `json_decode()` or pass `['allowed_classes' => false]` if strictly required."),
    ("PHP-EVAL-CODE", "critical", "CWE-94", re.compile(r"\b(?:eval|create_function|assert)\s*\([^;\n]*\$"), "Dynamic PHP code evaluation with variable input", "Remove dynamic code evaluation entirely."),
    ("PHP-EXTRACT-SUPERGLOBAL", "high", "CWE-915", re.compile(r"\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)"), "PHP extract() on superglobal allows variable overwriting", "Read explicit keys directly from validated request DTOs."),
    ("LARAVEL-RAW-SQL-INTERP", "high", "CWE-89", re.compile(r"""(?:DB::raw|whereRaw|orWhereRaw|orderByRaw|havingRaw)\s*\(\s*"[^"]*\$"""), "Laravel raw SQL interpolates PHP variable directly", "Pass values via parameter bindings (`whereRaw('x = ?', [$val])`)."),
    ("LARAVEL-BLADE-UNESCAPED", "high", "CWE-79", re.compile(r"\{!!\s*.+?\s*!!\}"), "Laravel Blade unescaped output `{!! ... !!}` detected", "Switch to auto-escaped `{{ ... }}` unless output is strictly sanitized."),
    ("PHP-CMD-SUPERGLOBAL", "critical", "CWE-78", re.compile(r"\b(?:shell_exec|system|passthru|exec|popen)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)"), "PHP OS command call receives request superglobal", "Avoid shell commands or strictly allowlist inputs and use `escapeshellarg()`."),
    ("LARAVEL-APP-DEBUG-TRUE", "high", "CWE-489", re.compile(r"^\s*APP_DEBUG\s*=\s*true\b", re.I), "Laravel APP_DEBUG=true enabled", "Set `APP_DEBUG=false` in production environments."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"""['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]\s*\]""", content) and re.search(r"""['"]supports_credentials['"]\s*=>\s*true""", content):
        findings.append(Finding("LARAVEL-CORS-WILDCARD-CREDS", "Laravel CORS allows '*' origin with supports_credentials => true", "critical", "potential", rel, "Permissive CORS with credentials weakens same-origin isolation.", "List explicit trusted HTTPS origins in `allowed_origins`.", "CWE-942", "high"))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*", "#")) and not line.lstrip().startswith("#!"):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"PHP/Laravel pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env"))
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source/config scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static PHP and Laravel web security auditor.")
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
