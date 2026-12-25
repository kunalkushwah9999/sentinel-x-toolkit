#!/usr/bin/env python3
"""Static Supabase / PostgreSQL Row-Level Security (RLS) SQL migration auditor (CWE-284/639).

Inspects `.sql` migration/schema files offline:
- `CREATE TABLE` statements lacking `ENABLE ROW LEVEL SECURITY` anywhere in the SQL file
- Overly permissive `CREATE POLICY` rules using `USING (true)` or `WITH CHECK (true)`
- `SECURITY DEFINER` PostgreSQL functions missing explicit `SET search_path` (search-path hijacking!)

Usage example:
    python3 scripts/13_web_api_elite/supabase_rls_policy_sql_auditor.py --input ./supabase/migrations --format json

Limitations & false-positive notes:
- Public catalog tables may intentionally allow `SELECT` with `USING (true)`; review write policies closely.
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

TOOL_NAME = "supabase_rls_policy_sql_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
CREATE_TBL_RE = re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[a-z0-9_]+\.)?([a-z0-9_]+)", re.I)
POLICY_TRUE_RE = re.compile(r"CREATE\s+POLICY\s+\"?([^\"\s]+)\"?[\s\S]{0,200}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)", re.I)
SEC_DEF_RE = re.compile(r"SECURITY\s+DEFINER", re.I)


def scan_sql(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    rls_tables = {m.group(1).lower() for m in re.finditer(r"ALTER\s+TABLE\s+(?:[a-z0-9_]+\.)?([a-z0-9_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", content, re.I)}
    for m in CREATE_TBL_RE.finditer(content):
        tbl = m.group(1).lower()
        if tbl not in rls_tables:
            findings.append(Finding("RLS-TABLE-NO-ENABLE", f"Table '{tbl}' lacks ENABLE ROW LEVEL SECURITY in migration", "high", "potential", f"{rel}:{tbl}", "Supabase/PostgREST tables exposed without RLS allow cross-user data access via anon/authenticated keys.", f"Add `ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;` and explicit ownership policies.", "CWE-284", "medium"))
    for m in POLICY_TRUE_RE.finditer(content):
        pol = m.group(1)
        ln = content[:m.start()].count("\n") + 1
        findings.append(Finding("RLS-POLICY-ALWAYS-TRUE", f"RLS policy '{pol}' permits USING(true) or WITH CHECK(true)", "high", "potential", f"{rel}:{ln}", "Unconditional `true` RLS policies bypass row ownership isolation (CWE-639).", "Restrict policy to `auth.uid() = user_id` / tenant membership (or verify intentionally public read-only SELECT).", "CWE-639", "high"))
    if SEC_DEF_RE.search(content) and not re.search(r"SET\s+search_path\s*=", content, re.I):
        findings.append(Finding("PG-SECURITY-DEFINER-NO-SEARCH-PATH", "SECURITY DEFINER function lacks explicit SET search_path", "medium", "potential", rel, "Functions running as owner without fixed `search_path` risk schema-shadowing attacks (CWE-426).", "Set `SET search_path = public, pg_temp` (or empty `''` with schema-qualified names).", "CWE-426", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.sql"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_sql(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-sql-audit", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Per-file SQL audit; RLS enabled in a later migration file may appear missing here."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Supabase / PostgreSQL RLS policy SQL auditor.")
    parser.add_argument("--input", required=True, help="SQL file or migrations directory.")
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
