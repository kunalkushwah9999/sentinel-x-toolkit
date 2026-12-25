#!/usr/bin/env python3
"""Static TOCTOU / race-condition DB-locking auditor for balance, coupon, and inventory code (CWE-362).

Strictly **defensive code review** (NOT a concurrent HTTP request flood tool!):
Detects Python/JS read-modify-write patterns on sensitive business resources (`balance`, `credit`,
`wallet`, `inventory`, `stock`, `quantity`, `coupon`, `redeem`, `used`, `limit`, `quota`, `votes`)
that check a value in memory and update it later WITHOUT visible DB locking or atomic primitives:
- Missing `select_for_update()`, `FOR UPDATE`, `with_for_update()`, `atomic()`, `F(...)`,
  `SERIALIZABLE`, `$inc`, `findOneAndUpdate`, or `UPDATE ... WHERE balance >= ...`

Usage example:
    python3 scripts/13_web_api_elite/race_condition_db_locking_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Intra-function static analysis cannot observe DB triggers, Redis distributed locks, or
  serializable connection pools configured globally.
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "race_condition_db_locking_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SENSITIVE_RES_RE = re.compile(r"\b(balance|credit|wallet|funds|inventory|stock|coupon|voucher|redeem|quota|uses_left|remaining|bonus|referral|refund)\b", re.I)
LOCK_GUARD_RE = re.compile(r"(select_for_update|with_for_update|for\s+update|serializable|repeatable\s+read|findoneandupdate|\$inc|advisory_lock|redlock|distributed_lock|idempoten|version\s*\+)", re.I)
DJANGO_F_RE = re.compile(r"\b(?:models\.)?F\s*\(")
MUTATE_OP_RE = re.compile(r"(?:-=|\+=|\.save\s*\(|\.update\s*\(|\.commit\s*\(|UPDATE\s+\w+\s+SET)", re.I)


def _scan_python(content: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        src = ast.unparse(fn) if hasattr(ast, "unparse") else ""
        if not SENSITIVE_RES_RE.search(src):
            continue
        has_check = any(isinstance(n, ast.If) and SENSITIVE_RES_RE.search(ast.unparse(n.test)) for n in ast.walk(fn))
        has_mutate = bool(MUTATE_OP_RE.search(src))
        if has_check and has_mutate and not (LOCK_GUARD_RE.search(src) or DJANGO_F_RE.search(src)):
            findings.append(
                Finding(
                    rule_id="RACE-TOCTOU-UNPROTECTED-UPDATE",
                    title=f"Read-check-modify pattern in '{fn.name}' lacks visible DB lock/atomic update",
                    severity="high",
                    status="potential",
                    target=f"{rel}:{fn.lineno}",
                    description=(
                        f"Function `{fn.name}` checks and mutates a balance/coupon/inventory value without visible "
                        "`select_for_update()`, `FOR UPDATE`, `F()`, or conditional atomic SQL update (WSTG-BUSL-04 / CWE-362)."
                    ),
                    remediation="Wrap inside a DB transaction using row-level locks (`SELECT ... FOR UPDATE`), atomic conditional `UPDATE ... SET balance = balance - x WHERE balance >= x`, or unique idempotency constraints.",
                    cwe="CWE-362",
                    confidence="medium",
                    evidence={"function": fn.name},
                    false_positive_notes="Safe if protected by a Redis lock, DB trigger, SERIALIZABLE isolation, or single-threaded worker.",
                )
            )
    return findings


def _scan_js(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if SENSITIVE_RES_RE.search(content) and re.search(r"\bif\s*\([^)]*(?:balance|credit|wallet|stock|inventory|coupon|redeem)", content, re.I) and re.search(r"(?:\.save\s*\(|\.updateOne\s*\(|-=\s*|UPDATE\s+)", content, re.I):
        if not LOCK_GUARD_RE.search(content):
            findings.append(Finding("RACE-JS-TOCTOU-REVIEW", "JS/TS read-check-modify flow lacks visible atomic update/lock", "medium", "potential", rel, "Conditional update on balance/coupon/inventory lacks visible `FOR UPDATE`, `findOneAndUpdate`, or `$inc` guard.", "Use atomic conditional updates or DB transactions with row locking.", "CWE-362", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in {".py", ".js", ".ts", ".mjs", ".cjs"}
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            findings.extend(_scan_python(txt, rel) if fp.suffix.lower() == ".py" else _scan_js(txt, rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static code audit only; never sends concurrent network race requests."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for TOCTOU / double-spend race-condition DB locking gaps.")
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
