#!/usr/bin/env python3
r"""Multi-language static auditor for unsafe ORM raw-SQL escape hatches (CWE-89).

Flags dynamic string interpolation inside raw SQL APIs (zero SQLi payloads generated!):
- Python Django: `.raw(f"...")`, `.extra(where=[...])`, `RawSQL(f"...")`
- Python SQLAlchemy: `text(f"...")`, `text("..." + ...)` / `.format(`
- Node Prisma/Sequelize/Knex/TypeORM: `$queryRawUnsafe`, `$executeRawUnsafe`,
  `sequelize.query(\`...\${`, `knex.raw(\`...\${`, `.query(\`...\${`
- Ruby ActiveRecord: `.find_by_sql("...#{`, `.where("...#{`

Usage example:
    python3 scripts/13_web_api_elite/sql_orm_raw_query_ast_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics do not trace constants interpolated safely (e.g., hardcoded column allowlists).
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

TOOL_NAME = "sql_orm_raw_query_ast_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".rb"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("SQL-ORM-PRISMA-UNSAFE", "high", re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\("), "Prisma unsafe raw SQL API ($queryRawUnsafe/$executeRawUnsafe)", "Switch to tagged template `$queryRaw` / `$executeRaw` with bound parameters."),
    ("SQL-ORM-DJANGO-RAW-DYNAMIC", "high", re.compile(r"""(?:\.raw\s*\(\s*(?:f['"]|[^)]*(?:\+|\.format\(|%\s))|\.extra\s*\(|RawSQL\s*\(\s*(?:f['"]|[^)]*(?:\+|\.format\()))"""), "Django raw/extra/RawSQL with dynamic SQL construction", "Use standard ORM queries or pass values strictly in `params=[...]`."),
    ("SQL-ORM-SQLALCHEMY-TEXT-DYNAMIC", "high", re.compile(r"""\btext\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*(?:\+|\.format\(|%))"""), "SQLAlchemy text() receives dynamically formatted string", "Use `:param` placeholders with `session.execute(text(sql), {'param': val})`."),
    ("SQL-ORM-JS-RAW-INTERPOLATION", "high", re.compile(r"""(?:sequelize\.query|knex\.raw|connection\.query|pool\.query|manager\.query)\s*\(\s*`[^`]*\$\{"""), "Node raw SQL call interpolates template literal `${...}`", "Use parameterized placeholders (`$1`, `?`) or ORM query builders."),
    ("SQL-ORM-RAILS-INTERPOLATION", "high", re.compile(r"""\.(?:find_by_sql|where|order)\s*\(\s*"[^"]*#\{"""), "Rails ActiveRecord interpolates `#{...}` directly into SQL string", "Use hash conditions (`where(col: val)`) or `?` placeholders."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Dynamic ORM raw-SQL pattern '{rule_id}' detected (CWE-89).", rem, "CWE-89", "medium", evidence={"line": idx}))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static pattern scan only; zero SQLi payloads generated."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for unsafe ORM raw-SQL escape hatches (CWE-89).")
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
