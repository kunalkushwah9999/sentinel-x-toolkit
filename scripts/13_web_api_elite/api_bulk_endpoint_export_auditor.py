#!/usr/bin/env python3
"""Static auditor for bulk-export, batch-ID, and CSV generation endpoints (CWE-639/1236/770).

Inspects Python/JS/TS/Java/Go modules implementing `/export`, `/bulk`, `/batch`, or CSV downloads:
- Batch ID lookups (`id__in`, `WHERE id IN`, `findMany({ where: { id: { in:`) lacking visible
  `tenant_id`/`org_id`/`owner_id` scope filter (bulk cross-tenant BOLA!)
- Batch/export arrays lacking visible max-size cap (`len(...) >`, `.length >`, `slice(0,`)
- CSV writers (`csv.writer`, `writerow`, `json2csv`) lacking spreadsheet formula neutralization (`=`, `+`, `-`, `@`)

Usage example:
    python3 scripts/13_web_api_elite/api_bulk_endpoint_export_auditor.py --input ./api --format json

Limitations & false-positive notes:
- Static module heuristics only; confirm RLS/batch limits in database layer.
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

TOOL_NAME = "api_bulk_endpoint_export_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".go"}
CTX_RE = re.compile(r"(?:bulk_|export_|/export|/bulk|/batch|csv\.writer|writerow|json2csv|id__in)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    if re.search(r"(?:id__in\s*=|WHERE\s+\w*id\s+IN\b|\bin\s*:\s*ids\b)", content, re.I) and not re.search(r"(?:tenant_?id|org_?id|owner_?id|user_?id|workspace_?id)", content, re.I):
        findings.append(Finding("BULK-ID-NO-TENANT-SCOPE", "Bulk ID query lacks visible tenant/owner scope filter", "high", "potential", rel, "Batch queries by client-supplied ID arrays without ownership filtering enable bulk BOLA (API1:2023).", "Intersect requested IDs with `tenant_id=current_user.tenant_id` / `owner_id=current_user.id`.", "CWE-639", "medium"))
    if re.search(r"(?:bulk|batch|ids)", content, re.I) and not re.search(r"(?:len\s*\([^)]+\)\s*[><]|length\s*[><]|maxItems|MAX_BATCH|slice\s*\(0)", content, re.I):
        findings.append(Finding("BULK-NO-BATCH-CAP", "Bulk/batch handler lacks visible array-size upper bound", "medium", "potential", rel, "Unbounded batch operations amplify DB/CPU load and exfiltration impact (API4:2023).", "Reject batch lists exceeding a conservative cap (e.g., 100 items).", "CWE-770", "low"))
    if re.search(r"(?:csv\.writer|writerow|json2csv)", content, re.I) and not re.search(r"(?:neutraliz|escape_csv|csv_escape|formula|['\"]\s*=\s*['\"]|startswith\s*\(\s*\([^)]*['\"]=['\"])", content, re.I):
        findings.append(Finding("CSV-FORMULA-INJECTION-RISK", "CSV export writer lacks visible spreadsheet formula neutralization", "medium", "potential", rel, "Leading `=`, `+`, `-`, `@` characters in untrusted cells execute formulas when opened in spreadsheet tools (CWE-1236).", "Prefix cells starting with `=`, `+`, `-`, `@`, `\\t`, or `\\r` with a single quote `'` before writing.", "CWE-1236", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static bulk/export audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for bulk export, batch-ID, and CSV injection risks.")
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
