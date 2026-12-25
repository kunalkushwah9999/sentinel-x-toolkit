#!/usr/bin/env python3
"""Audit `localStorage` and `sessionStorage` usage for sensitive credential/PII keys.

Usage example:
    python3 scripts/06_js_frontend/js_storage_usage_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Flags key names matching sensitive patterns; value literals are never emitted.
- Storing non-secret UI preferences (theme, locale) in Web Storage is safe.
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

TOOL_NAME = "js_storage_usage_auditor"
TOOL_VERSION = "0.1.0"
SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}

SET_ITEM_RE = re.compile(r"""\b(localStorage|sessionStorage)\.setItem\s*\(\s*['"`]([^'"`]+)['"`]""")
DOT_ASSIGN_RE = re.compile(r"""\b(localStorage|sessionStorage)\.([A-Za-z_]\w*)\s*=""")
SENSITIVE_KEY_RE = re.compile(
    r"(token|jwt|auth|session|sid|password|passwd|secret|api_?key|private_?key|ssn|credit_?card|card_?num|cvv|bearer|refresh)",
    re.IGNORECASE,
)


def scan_text(text: str, source_file: str) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    total_writes = 0
    for ln, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")) or "sentinelx: ignore-storage" in line:
            continue
        for regex in (SET_ITEM_RE, DOT_ASSIGN_RE):
            for match in regex.finditer(line):
                store, key = match.group(1), match.group(2)
                if key in {"setItem", "getItem", "removeItem", "clear"}:
                    continue
                total_writes += 1
                if SENSITIVE_KEY_RE.search(key):
                    sev = "high" if store == "localStorage" else "medium"
                    findings.append(
                        Finding(
                            rule_id="JS-STORAGE-SENSITIVE-KEY",
                            title=f"Sensitive-looking key '{key}' written to {store}",
                            severity=sev,
                            status="potential",
                            target=f"{source_file}:{ln}",
                            description=f"Web Storage (`{store}`) is readable by any JavaScript running on the origin (XSS theft risk).",
                            remediation="Store session credentials in `HttpOnly; Secure; SameSite=Lax/Strict` cookies instead of Web Storage.",
                            cwe="CWE-922",
                            confidence="medium",
                            false_positive_notes="Key name may denote a non-secret flag (e.g., `auth_banner_dismissed`).",
                        )
                    )
    return findings, total_writes


def scan_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if p.is_file() and p.suffix.lower() in SUFFIXES and "node_modules" not in p.parts
    ]
    findings: list[Finding] = []
    total_writes = 0
    for fp in files:
        fl, cnt = scan_text(fp.read_text(encoding="utf-8", errors="ignore"), str(fp))
        findings.extend(fl)
        total_writes += cnt
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "storage_writes_seen": total_writes},
        limitations=["Dynamic variable key names (`localStorage.setItem(k, v)`) are not resolved statically."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit JS/TS Web Storage usage for sensitive key names.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    try:
        report = scan_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
