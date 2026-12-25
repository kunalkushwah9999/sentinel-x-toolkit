#!/usr/bin/env python3
"""Static Tauri desktop app `tauri.conf.json` security/capability auditor (CWE-693/918/22).

Flags:
- `"csp": null` or missing CSP under `tauri.security` / `app.security`
- `dangerousDisableAssetCspModification: true`
- Over-broad Tauri v1 `allowlist.shell.all: true`, `allowlist.fs.scope: ["**"]`, `allowlist.http.scope: ["https://**"]`

Usage example:
    python3 scripts/13_web_api_elite/tauri_webview_config_auditor.py --input tauri.conf.json --format json

Limitations & false-positive notes:
- Tauri v2 capability JSON files under `src-tauri/capabilities/` should also be reviewed manually.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "tauri_webview_config_auditor"
TOOL_VERSION = "0.1.0"


def audit_conf(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    tauri = data.get("tauri") or {}
    sec = tauri.get("security") or (data.get("app") or {}).get("security") or {}
    if sec.get("csp") is None:
        findings.append(Finding("TAURI-CSP-DISABLED", "Tauri security.csp is null or missing", "high", "verified", target, "Missing CSP weakens XSS containment inside privileged desktop webview.", "Define a strict `default-src 'self'` CSP.", "CWE-693", "high"))
    if sec.get("dangerousDisableAssetCspModification") is True:
        findings.append(Finding("TAURI-CSP-MOD-DISABLED", "dangerousDisableAssetCspModification enabled", "medium", "verified", target, "Weakens Tauri asset CSP hardening.", "Keep `dangerousDisableAssetCspModification: false`.", "CWE-693", "high"))
    allow = tauri.get("allowlist") or {}
    if (allow.get("shell") or {}).get("all") is True:
        findings.append(Finding("TAURI-SHELL-ALL", "Tauri allowlist.shell.all is true", "critical", "verified", target, "Broad shell capability turns webview XSS into OS execution.", "Disable `shell.all` and allowlist only exact binaries/args.", "CWE-78", "high"))
    fs_scope = (allow.get("fs") or {}).get("scope") or []
    if "**" in fs_scope or "$HOME/**" in fs_scope:
        findings.append(Finding("TAURI-FS-BROAD-SCOPE", f"Tauri allowlist.fs.scope overly broad: {fs_scope}", "high", "verified", target, "Broad filesystem scopes expose user files if webview is compromised.", "Restrict `fs.scope` to dedicated `$APPCONFIG` / `$APPDATA` subdirectories.", "CWE-22", "high"))
    http_scope = (allow.get("http") or {}).get("scope") or []
    if any(s in {"https://**", "http://**", "*"} for s in http_scope):
        findings.append(Finding("TAURI-HTTP-BROAD-SCOPE", f"Tauri allowlist.http.scope overly broad: {http_scope}", "high", "verified", target, "Wildcard HTTP scopes widen webview SSRF reach.", "Allowlist exact required API origins.", "CWE-918", "high"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-tauri-config", target, started, utc_now_iso(), findings, {"checked": True}, ["Offline tauri.conf.json audit only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit tauri.conf.json security and allowlist settings offline.")
    parser.add_argument("--input", required=True, help="Path to tauri.conf.json.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Config file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object.")
        report = audit_conf(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
