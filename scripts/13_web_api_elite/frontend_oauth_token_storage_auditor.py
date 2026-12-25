#!/usr/bin/env python3
"""Static SPA auditor for insecure OAuth/JWT token storage in browser memory (CWE-522 / CWE-922).

Flags frontend JS/TS code persisting bearer tokens in XSS-readable browser stores:
- `localStorage.setItem` / `sessionStorage.setItem` with `token`, `access_token`, `refresh_token`,
  `id_token`, `jwt`, `auth`
- Writing session/auth tokens via `document.cookie =` (cannot set `HttpOnly` from JS!)
- Reading `access_token`/`id_token` from `window.location.hash` (implicit-flow remnant!)

Usage example:
    python3 scripts/13_web_api_elite/frontend_oauth_token_storage_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Public non-sensitive flags stored under names containing `auth` (e.g., `authUiTheme`) may be benign.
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

TOOL_NAME = "frontend_oauth_token_storage_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".next"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("SPA-TOKEN-WEBSTORAGE", "high", re.compile(r"""(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(?:access_?token|refresh_?token|id_?token|\bjwt\b|auth_?token|bearer)[^'"]*['"]""", re.I), "OAuth/JWT token stored in Web Storage (XSS-exfiltratable!)", "Store refresh/session tokens strictly in `HttpOnly; Secure; SameSite` cookies (BFF pattern)."),
    ("SPA-TOKEN-DOC-COOKIE", "high", re.compile(r"""document\.cookie\s*=\s*[^;\n]*(?:token|jwt|session|sid|auth)""", re.I), "Auth token written via document.cookie (lacks HttpOnly protection)", "Set auth cookies server-side with `HttpOnly; Secure; SameSite=Lax/Strict`."),
    ("SPA-TOKEN-LOCATION-HASH", "medium", re.compile(r"""location\.hash[^\n]*(?:access_?token|id_?token)""", re.I), "OAuth token parsed from URL fragment (window.location.hash)", "Migrate to Authorization Code flow with PKCE (S256)."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Insecure SPA token storage pattern '{rule_id}' detected.", rem, "CWE-922", "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static frontend source audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit SPA source code for insecure OAuth/JWT browser token storage.")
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
