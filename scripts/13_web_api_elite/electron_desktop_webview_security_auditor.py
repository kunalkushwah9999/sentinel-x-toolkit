#!/usr/bin/env python3
"""Static Electron desktop webview security auditor (CWE-79 / CWE-94 / CWE-295).

Flags classic Electron XSS-to-RCE misconfigurations offline:
- `nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`, `sandbox: false`
- `allowRunningInsecureContent: true`, `enableRemoteModule: true`
- `shell.openExternal(` called on dynamic variables without URL scheme allowlisting (`https:`)

Usage example:
    python3 scripts/13_web_api_elite/electron_desktop_webview_security_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static regex scan only; verify preload script exposure manually.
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

TOOL_NAME = "electron_desktop_webview_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("ELECTRON-NODE-INTEGRATION", "critical", "CWE-94", re.compile(r"\bnodeIntegration\s*:\s*true\b"), "Electron nodeIntegration enabled in renderer", "Set `nodeIntegration: false` and expose minimal APIs via preload `contextBridge`."),
    ("ELECTRON-NO-CONTEXT-ISOLATION", "critical", "CWE-94", re.compile(r"\bcontextIsolation\s*:\s*false\b"), "Electron contextIsolation disabled", "Enable `contextIsolation: true` (default)."),
    ("ELECTRON-WEBSECURITY-OFF", "high", "CWE-295", re.compile(r"\bwebSecurity\s*:\s*false\b"), "Electron webSecurity disabled (SOP disabled)", "Set `webSecurity: true`."),
    ("ELECTRON-SANDBOX-OFF", "high", "CWE-250", re.compile(r"\bsandbox\s*:\s*false\b"), "Electron renderer sandbox disabled", "Keep `sandbox: true`."),
    ("ELECTRON-INSECURE-CONTENT", "medium", "CWE-319", re.compile(r"\ballowRunningInsecureContent\s*:\s*true\b"), "Electron allows mixed HTTP content in HTTPS pages", "Set `allowRunningInsecureContent: false`."),
    ("ELECTRON-REMOTE-MODULE", "high", "CWE-94", re.compile(r"\benableRemoteModule\s*:\s*true\b"), "Deprecated Electron remote module enabled", "Remove remote module; use strict typed `ipcMain.handle` channels."),
    ("ELECTRON-OPEN-EXTERNAL-DYNAMIC", "medium", "CWE-78", re.compile(r"""shell\.openExternal\s*\(\s*(?!['"]https://)"""), "shell.openExternal() called with dynamic URL", "Validate URL parses cleanly and uses strictly `https:` scheme before calling `openExternal`."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Electron security setting '{rule_id}' detected.", rem, cwe, "high"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Electron config scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Electron desktop webview security auditor.")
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
