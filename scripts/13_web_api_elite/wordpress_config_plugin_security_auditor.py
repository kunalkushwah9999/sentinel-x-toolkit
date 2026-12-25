#!/usr/bin/env python3
"""Static WordPress configuration, plugin & theme PHP security auditor (OWASP / CWE-16/89/862).

Audits local `wp-config.php`, theme, and plugin PHP files (strictly redacted secrets!):
- `WP_DEBUG` / `WP_DEBUG_DISPLAY` set to `true`
- Missing or `false` `DISALLOW_FILE_EDIT` (admin theme/plugin code editor risk!)
- Default `$table_prefix = 'wp_'`
- Hardcoded non-placeholder `DB_PASSWORD` (strictly redacted!)
- Unauthenticated `wp_ajax_nopriv_` hooks lacking visible `check_ajax_referer`/`current_user_can`
- `$wpdb->query(...)` / `$wpdb->get_results(...)` interpolating variables without `$wpdb->prepare(`
- REST routes (`register_rest_route`) using `'permission_callback' => '__return_true'`

Usage example:
    python3 scripts/13_web_api_elite/wordpress_config_plugin_security_auditor.py --input ./wp-content --format json

Limitations & false-positive notes:
- Public read-only REST endpoints may intentionally use `__return_true`; verify mutating routes manually.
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

TOOL_NAME = "wordpress_config_plugin_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "cache"}


def scan_wp(content: str, rel: str, name: str) -> list[Finding]:
    findings: list[Finding] = []
    if name.lower() == "wp-config.php":
        if re.search(r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true\s*\)", content, re.I):
            findings.append(Finding("WP-DEBUG-TRUE", "wp-config.php enables WP_DEBUG", "high", "verified", rel, "Exposes PHP notices, paths, and query diagnostics.", "Set `WP_DEBUG` and `WP_DEBUG_DISPLAY` to `false` in production.", "CWE-489", "high"))
        if not re.search(r"define\s*\(\s*['\"]DISALLOW_FILE_EDIT['\"]\s*,\s*true\s*\)", content, re.I):
            findings.append(Finding("WP-FILE-EDIT-ALLOWED", "wp-config.php omits DISALLOW_FILE_EDIT = true", "medium", "verified", rel, "Admin-level XSS/session hijack can edit PHP files directly via dashboard.", "Define `DISALLOW_FILE_EDIT` as `true`.", "CWE-94", "high"))
        if re.search(r"\$table_prefix\s*=\s*['\"]wp_['\"]", content):
            findings.append(Finding("WP-DEFAULT-TABLE-PREFIX", "wp-config.php uses default 'wp_' table prefix", "low", "verified", rel, "Hardening note: custom table prefix reduces automated query assumptions.", "Consider non-default table prefix on new installs.", "CWE-16", "high"))
        if re.search(r"define\s*\(\s*['\"]DB_PASSWORD['\"]\s*,\s*['\"](?!<|changeme|password_here)[^'\"]{4,}['\"]", content, re.I):
            findings.append(Finding("WP-HARDCODED-DB-PASSWORD", "wp-config.php defines literal DB_PASSWORD (value redacted)", "high", "potential", rel, "Literal database credentials risk exposure via backups or LFI.", "Inject DB credentials from environment/secrets manager.", "CWE-798", "high", evidence={"value_redacted": True}))

    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if re.search(r"\$wpdb->(?:query|get_results|get_row|get_var)\s*\(\s*\"[^\"]*\$", line) and "prepare" not in line.lower():
            findings.append(Finding("WP-SQL-NO-PREPARE", "WordPress $wpdb query interpolates variable without prepare()", "high", "potential", loc, "Unprepared `$wpdb` SQL enables SQL injection (CWE-89).", "Wrap SQL statements strictly with `$wpdb->prepare(...)`.", "CWE-89", "high"))
        if re.search(r"['\"]permission_callback['\"]\s*=>\s*['\"]__return_true['\"]", line):
            findings.append(Finding("WP-REST-OPEN-PERMISSION", "register_rest_route uses permission_callback '__return_true'", "medium", "potential", loc, "Open REST route allows unauthenticated callers (verify strictly public read-only!).", "Require `current_user_can(...)` capability checks for non-public endpoints.", "CWE-862", "high"))
    if "wp_ajax_nopriv_" in content and not re.search(r"(?:check_ajax_referer|wp_verify_nonce)", content):
        findings.append(Finding("WP-AJAX-NOPRIV-NO-NONCE", "Unauthenticated wp_ajax_nopriv_ handler lacks visible nonce check", "medium", "potential", rel, "Missing CSRF/nonce check on public AJAX actions widens abuse risk.", "Verify nonces (`check_ajax_referer`) and authorize inputs strictly.", "CWE-352", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.php"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_wp(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.name))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files), "values_redacted": True}, ["Static WordPress PHP/config audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static WordPress wp-config.php, theme, and plugin security auditor.")
    parser.add_argument("--input", required=True, help="wp-config.php, plugin/theme file, or directory.")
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
