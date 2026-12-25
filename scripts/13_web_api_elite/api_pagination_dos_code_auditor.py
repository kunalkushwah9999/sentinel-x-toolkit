#!/usr/bin/env python3
"""Static API pagination & query-limit bounds auditor (OWASP API4:2023 / CWE-770).

Flags Python, JS/TS, and Go handlers reading `limit`/`page_size`/`per_page`/`take` directly
from request query parameters and passing them to DB queries without an upper-bound cap
(`min(`, `Math.min(`, `le=`, `max=`, `<= 100`, `cap`).

Usage example:
    python3 scripts/13_web_api_elite/api_pagination_dos_code_auditor.py --input ./api --format json

Limitations & false-positive notes:
- Global ORM max-page-size settings (e.g., DRF `PAGE_SIZE`) may protect endpoints outside the file.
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

TOOL_NAME = "api_pagination_dos_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go"}

PARAM_READ_RE = re.compile(r"""\b(?:limit|page_?size|per_?page|pageSize|take)\s*[:=]\s*[^\n]*(?:req\.query|request\.args|request\.GET|query_params|r\.URL\.Query)""", re.I)
BOUND_GUARD_RE = re.compile(r"""(?:\bmin\s*\(|Math\.min\s*\(|clamp|\ble\s*=\s*\d+|\bmax\s*=\s*\d+|\b(?:limit|page_?size|per_?page|pageSize|take)\s*<=?\s*\d+|\b(?:limit|page_?size|per_?page|pageSize|take)\s*>\s*\d+|MAX_LIMIT|MAX_PAGE)""", re.I)
DB_LIMIT_RE = re.compile(r"""(?:\.limit\s*\(|\bLIMIT\b|\btake\s*:|\bper_page\s*=)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if not DB_LIMIT_RE.search(content):
        return []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if PARAM_READ_RE.search(line):
            window = "\n".join(lines[max(0, idx - 1):min(len(lines), idx + 6)])
            if not BOUND_GUARD_RE.search(window):
                findings.append(Finding("API-PAGINATION-UNBOUNDED", "Client pagination limit/page_size lacks visible upper-bound cap", "medium", "potential", f"{rel}:{idx + 1}", "Unbounded client-supplied page sizes enable heavy DB queries and memory exhaustion (OWASP API4:2023).", "Clamp pagination strictly (e.g., `limit = max(1, min(raw_limit, 100))`).", "CWE-770", "medium", evidence={"line": idx + 1}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check; ORM/framework global max-page limits are not inspected."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static API pagination and query-bounds auditor (API4:2023).")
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
