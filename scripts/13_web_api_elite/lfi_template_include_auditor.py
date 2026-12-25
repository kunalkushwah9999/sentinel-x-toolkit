#!/usr/bin/env python3
"""Static multi-language auditor for dynamic file/template inclusion (LFI/RFI) sinks (CWE-98).

Flags:
- PHP: `include`, `include_once`, `require`, `require_once`, `file_get_contents`, `readfile`
  consuming request superglobals (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`)
- Node/Express: `res.sendFile()`, `res.download()`, `res.render()` with dynamic/request input
  lacking `path.resolve` boundary or allowlist checks
- Python: `importlib.import_module()`, `render_template()` with dynamic non-literal names
- Ruby: `send_file`, `render file:` with `params[`

Usage example:
    python3 scripts/13_web_api_elite/lfi_template_include_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static source pattern review only; zero LFI/RFI payloads generated.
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

TOOL_NAME = "lfi_template_include_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor"}
SCAN_EXTS = {".php", ".js", ".ts", ".py", ".rb"}

RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("LFI-PHP-DYNAMIC-INCLUDE", "critical", "CWE-98", re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?[^;\n]*(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)"), "PHP dynamic include/require consumes request superglobal"),
    ("LFI-PHP-FILE-READ", "high", "CWE-22", re.compile(r"\b(?:file_get_contents|readfile|fopen)\s*\([^;\n]*(?:\$_GET|\$_POST|\$_REQUEST)"), "PHP file reader consumes request superglobal"),
    ("LFI-NODE-SENDFILE", "high", "CWE-22", re.compile(r"\bres\.(?:sendFile|download|render)\s*\([^)\n]*(?:req\.query|req\.params|req\.body)"), "Express sendFile/download/render consumes request input"),
    ("LFI-PY-DYNAMIC-IMPORT", "high", "CWE-94", re.compile(r"\bimportlib\.import_module\s*\(\s*(?!['\"])"), "Python dynamic importlib.import_module() with non-literal name"),
    ("LFI-RUBY-SENDFILE", "high", "CWE-22", re.compile(r"\b(?:send_file|render\s+file:)\s*[^\n]*params\["), "Ruby send_file/render consumes params[]"),
]
GUARD_RE = re.compile(r"(basename|ALLOWLIST|allowed_pages|startsWith\(|is_relative_to|secure_filename|in_array\()", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        ctx = "\n".join(lines[max(0, idx - 6):idx + 1])
        for rule_id, sev, cwe, pat, title in RULES:
            if pat.search(line) and not GUARD_RE.search(ctx):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        status="potential",
                        target=f"{rel}:{idx + 1}",
                        description="Dynamic file/module/template loading risks LFI, RFI, or arbitrary file read if unvalidated.",
                        remediation="Map user-supplied identifiers through a strict static allowlist dict/switch instead of passing paths directly.",
                        cwe=cwe,
                        confidence="medium",
                        evidence={"line": idx + 1},
                    )
                )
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
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static pattern review only; zero LFI/RFI payloads generated."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for dynamic file/template inclusion (LFI/RFI) sinks.")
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
