#!/usr/bin/env python3
"""Scan JS/TS/React/Vue frontend code for client-side-only authorization anti-patterns (CWE-602).

Flags:
- Reading role/privilege flags from mutable browser storage (`localStorage.getItem('isAdmin'|'role'|'tier')`,
  `sessionStorage.getItem(...)`, client cookie parsing)
- Client-side `if (isAdmin)` / `user.role === 'admin'` gates around sensitive API calls or admin routes
  (remind to verify backend API enforces RBAC independently!)
- Hardcoded admin/internal endpoints or feature-flag bypass booleans (`enableAdmin = true`)

Usage example:
    python3 scripts/13_web_api_elite/client_side_authz_leak_auditor.py --input ./src --format json

Limitations & false-positive notes:
- UI rendering checks (`if (user.isAdmin) showMenu()`) are harmless IF AND ONLY IF every backend
  API call independently enforces authorization server-side.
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

TOOL_NAME = "client_side_authz_leak_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte"}

RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("CLIENT-AUTHZ-STORAGE-ROLE", "high", "CWE-602", re.compile(r"(?:localStorage|sessionStorage)\.getItem\s*\(\s*['\"](?:is_?admin|admin|role|roles|permissions?|plan|tier|subscription|verified)['\"]", re.I), "Role/privilege flag read from client-mutable Web Storage"),
    ("CLIENT-AUTHZ-ROLE-CHECK", "info", "CWE-602", re.compile(r"\b(?:user\.|currentUser\.|state\.|profile\.)?(?:isAdmin|is_admin|role\s*===?\s*['\"](?:admin|superadmin|owner)['\"])", re.I), "Client-side admin/role check detected (verify backend RBAC!)"),
    ("CLIENT-AUTHZ-ADMIN-ENDPOINT", "low", "CWE-200", re.compile(r"['\"]/api/(?:admin|internal|superadmin|debug|impersonate)[^'\"]*['\"]", re.I), "Frontend bundle references privileged/internal API endpoint"),
    ("CLIENT-AUTHZ-BYPASS-FLAG", "medium", "CWE-489", re.compile(r"\b(?:bypassAuth|skipAuth|disableAuth|enableAdmin|debugAdmin)\s*[:=]\s*true\b", re.I), "Hardcoded client-side auth-bypass or debug-admin flag enabled"),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{line_no}", f"Pattern '{rule_id}' found on line {line_no}; client-side checks never enforce security.", "Enforce all role, plan, and tenant authorization strictly on backend APIs.", cwe, "medium" if sev != "info" else "low", evidence={"line": line_no}))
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
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["UI gating checks are informational only when paired with enforced backend RBAC."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit frontend code for client-side-only authorization anti-patterns.")
    parser.add_argument("--input", required=True, help="Frontend file or directory.")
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
