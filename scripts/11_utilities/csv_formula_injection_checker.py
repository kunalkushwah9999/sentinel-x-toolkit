#!/usr/bin/env python3
"""Audit CSV exports for spreadsheet formula-injection risks (and optionally sanitize).

Detects cells starting with `=`, `+`, `-`, `@`, `\\t`, or `\\r` (avoiding false
positives on pure numeric values like `-42.5` or `+3.14`!). Also supports
`--sanitize-output <clean.csv>` to prefix flagged cells with a single quote (`'`)
so Excel/LibreOffice/Sheets render them strictly as text.

Usage example:
    python3 scripts/11_utilities/csv_formula_injection_checker.py \
        --input export.csv --sanitize-output clean_export.csv --format json

Limitations & false-positive notes:
- Formula-injection impact depends on whether downstream spreadsheet software
  evaluates formulas when opening the CSV; numeric literals are excluded from
  findings by default.
"""

from __future__ import annotations

import argparse
import csv
import io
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
    atomic_write_text,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "csv_formula_injection_checker"
TOOL_VERSION = "0.1.0"
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
NUMERIC_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")


def is_formula_risk(cell: str) -> bool:
    if not cell:
        return False
    if cell[0] not in FORMULA_PREFIXES:
        return False
    if cell[0] in {"+", "-"} and NUMERIC_RE.match(cell.strip()):
        return False
    return True


def audit_csv(text: str, target: str) -> tuple[ToolReport, list[list[str]]]:
    started = utc_now_iso()
    reader = csv.reader(io.StringIO(text))
    findings: list[Finding] = []
    sanitized_rows: list[list[str]] = []
    row_count = 0
    flagged_cells = 0

    for row_idx, row in enumerate(reader, 1):
        row_count += 1
        clean_row: list[str] = []
        for col_idx, cell in enumerate(row, 1):
            if is_formula_risk(cell):
                flagged_cells += 1
                preview = repr(cell[0])
                findings.append(
                    Finding(
                        rule_id="CSV-FORMULA-PREFIX",
                        title=f"Potential spreadsheet formula prefix ({preview}) at row {row_idx}, col {col_idx}",
                        severity="medium",
                        status="potential",
                        target=f"{target}:R{row_idx}C{col_idx}",
                        description=f"Cell begins with formula trigger character {preview} (content preview redacted/truncated).",
                        remediation="Prefix untrusted cell values starting with =, +, -, @, TAB, or CR with a single quote (`'`) or export as strict JSON/XLSX text cells.",
                        cwe="CWE-1236",
                        confidence="high",
                        false_positive_notes="Benign strings (e.g., phone numbers starting with '+') trigger this rule; review context.",
                    )
                )
                clean_row.append("'" + cell)
            else:
                clean_row.append(cell)
        sanitized_rows.append(clean_row)

    report = ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"rows_scanned": row_count, "flagged_cells": flagged_cells},
        limitations=[
            "Does not evaluate spreadsheet macro files (`.xlsm`) or embedded Excel formulas inside `.xlsx`.",
        ],
    )
    return report, sanitized_rows


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit CSV exports for formula-injection risks.")
    parser.add_argument("--input", required=True, help="Path to CSV file.")
    parser.add_argument("--sanitize-output", help="Optional path to write quote-neutralized CSV.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("CSV file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report, sanitized_rows = audit_csv(path.read_text(encoding="utf-8", errors="replace"), str(path))
        if args.sanitize_output:
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerows(sanitized_rows)
            atomic_write_text(args.sanitize_output, buf.getvalue())
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
