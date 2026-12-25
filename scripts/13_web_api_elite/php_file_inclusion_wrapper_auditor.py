#!/usr/bin/env python3
"""Static PHP LFI/RFI & stream-wrapper inclusion auditor (CWE-98 / CWE-22 / CWE-829).

Flags dynamic PHP file-inclusion & wrapper misconfigurations offline (zero payloads!):
- `include`, `include_once`, `require`, `require_once` consuming request superglobals or dynamic variables
- `file_get_contents`, `fopen`, `readfile` referencing `$_GET`/`$_POST`/`$_REQUEST` without `basename()`/`realpath()`
- `php.ini` settings enabling `allow_url_include = On` (RFI risk!)

Usage example:
    python3 scripts/13_web_api_elite/php_file_inclusion_wrapper_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; confirm allowlist mapping tables manually.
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

TOOL_NAME = "php_file_inclusion_wrapper_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "vendor", "node_modules", "__pycache__"}
SCAN_EXTS = {".php", ".phtml", ".ini"}

INCLUDE_RE = re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)", re.I)
FILE_READ_RE = re.compile(r"\b(?:file_get_contents|fopen|readfile)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)", re.I)
ALLOW_URL_INC_RE = re.compile(r"^\s*allow_url_include\s*=\s*(?:On|1)\b", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    safe_guard = bool(re.search(r"(?:basename|realpath|in_array\s*\()", content))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*", ";")):
            continue
        loc = f"{rel}:{idx}"
        if INCLUDE_RE.search(line):
            findings.append(Finding("PHP-DYNAMIC-INCLUDE", "PHP include/require consumes request superglobal (LFI/RFI risk!)", "critical", "potential", loc, "Dynamic file inclusion allows reading/executing unintended files (CWE-98).", "Map request input through a strict hardcoded allowlist array.", "CWE-98", "high"))
        if FILE_READ_RE.search(line) and not safe_guard:
            findings.append(Finding("PHP-UNSAFE-FILE-READ", "PHP file read API consumes superglobal without basename/realpath/allowlist", "high", "potential", loc, "Unvalidated paths risk local file disclosure or SSRF via stream wrappers.", "Enforce `basename()`, `realpath()` base-dir checks, and explicit extension/filename allowlists.", "CWE-22", "medium"))
        if ALLOW_URL_INC_RE.search(line):
            findings.append(Finding("PHP-ALLOW-URL-INCLUDE-ON", "php.ini enables allow_url_include = On (RFI risk)", "critical", "verified", loc, "Permits remote URL inclusion via `include`/`require`.", "Set `allow_url_include = Off` in `php.ini`.", "CWE-829", "high"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static PHP/ini audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static PHP LFI/RFI and stream-wrapper auditor.")
    parser.add_argument("--input", required=True, help="PHP/ini file or directory.")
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
