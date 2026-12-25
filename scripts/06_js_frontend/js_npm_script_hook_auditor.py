#!/usr/bin/env python3
"""Audit `package.json` lifecycle scripts (`preinstall`/`install`/`postinstall`) for supply-chain risk.

Flags:
- Presence of risky install hooks (`preinstall`, `install`, `postinstall`, `prepare`, `prepublish`)
- Network download-and-execute patterns (`curl|sh`, `wget|bash`, `powershell`, `Invoke-WebRequest`)
- Dynamic evaluation or obfuscation indicators (`eval(`, `new Function`, `Buffer.from(..., 'base64')`, `atob(`)
- Sensitive env/credential inspection hints (`process.env`, `.npmrc`, `.ssh`, `id_rsa`, `AWS_SECRET`)
- Plaintext `http://` URLs inside scripts

Usage example:
    python3 scripts/06_js_frontend/js_npm_script_hook_auditor.py --input ./package.json --format json

Limitations & false-positive notes:
- Legitimate native-addon packages (e.g., `esbuild`, `node-gyp`) use install scripts; always inspect
  referenced local JS files manually as well.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "js_npm_script_hook_auditor"
TOOL_VERSION = "0.1.0"

LIFECYCLE_HOOKS = {"preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare"}
RISK_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("NPM-HOOK-REMOTE-EXEC", "critical", "CWE-829", re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|node|python)", re.I), "Lifecycle script pipes remote download directly to shell/interpreter"),
    ("NPM-HOOK-POWERSHELL-DL", "critical", "CWE-829", re.compile(r"\b(?:powershell|pwsh|Invoke-WebRequest|iwr|DownloadString)\b", re.I), "Script invokes PowerShell downloader pattern"),
    ("NPM-HOOK-NETWORK-FETCH", "high", "CWE-829", re.compile(r"\b(?:curl|wget|nc|netcat|ncat|scp|ftp)\b", re.I), "Script performs outbound network transfer during install/build"),
    ("NPM-HOOK-DYNAMIC-EVAL", "high", "CWE-95", re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|Buffer\.from\([^)]*base64|atob\s*\()", re.I), "Script uses dynamic code evaluation or base64 decoding"),
    ("NPM-HOOK-SENSITIVE-ACCESS", "critical", "CWE-200", re.compile(r"(?:\.npmrc|\.ssh|id_rsa|\.aws|AWS_SECRET|GITHUB_TOKEN|NPM_TOKEN|process\.env)", re.I), "Script references credential files or environment secrets"),
    ("NPM-HOOK-HTTP-URL", "medium", "CWE-319", re.compile(r"http://(?!localhost|127\.0\.0\.1)", re.I), "Script references plaintext HTTP URL"),
]


def audit_package_json(data: dict[str, Any], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings

    for sname, raw_cmd in sorted(scripts.items()):
        cmd = str(raw_cmd or "")
        is_hook = sname.lower() in LIFECYCLE_HOOKS
        if is_hook:
            findings.append(
                Finding(
                    rule_id="NPM-HOOK-PRESENT",
                    title=f"Lifecycle script '{sname}' defined",
                    severity="low",
                    status="informational",
                    target=f"{rel}:scripts.{sname}",
                    description="Install/prepare lifecycle hooks run automatically during package install/build.",
                    remediation="Inspect the invoked script carefully; use `npm ci --ignore-scripts` in untrusted CI environments.",
                    cwe="CWE-829",
                    confidence="high",
                    evidence={"script": sname, "command_preview": cmd[:120]},
                )
            )
        for rule_id, sev, cwe, pat, title in RISK_PATTERNS:
            if pat.search(cmd):
                eff_sev = sev if is_hook or sev == "critical" else "medium"
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=f"{title} in '{sname}'",
                        severity=eff_sev,
                        status="potential",
                        target=f"{rel}:scripts.{sname}",
                        description=f"Pattern '{rule_id}' matched inside npm script '{sname}'.",
                        remediation="Remove dynamic downloads/eval/secret reads from npm scripts; vendor verified artifacts with checksums.",
                        cwe=cwe,
                        confidence="high" if is_hook else "medium",
                        evidence={"script": sname, "is_lifecycle_hook": is_hook, "command_preview": cmd[:120]},
                        false_positive_notes="Benign build scripts may read non-secret env flags like NODE_ENV or fetch local dev assets.",
                    )
                )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("package.json")) if "node_modules" not in p.parts
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            data = json.loads(fpath.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("package.json root must be an object.")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(audit_package_json(data, rel))
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"package_json_files": len(files)},
        limitations=["Inspects inline package.json scripts only; follow referenced .js/.sh helper files manually."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit package.json lifecycle hooks for supply-chain risk.")
    parser.add_argument("--input", required=True, help="package.json file or directory.")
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
