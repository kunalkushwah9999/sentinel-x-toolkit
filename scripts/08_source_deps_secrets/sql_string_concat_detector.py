#!/usr/bin/env python3
"""Python AST-based detector for non-parameterized SQL query construction.

Detects `.execute()`, `.executemany()`, `.raw()`, `read_sql()`, and `text()` calls
whose first argument is dynamically built using:
- f-strings (`ast.JoinedStr`) containing SQL keywords.
- `+` string concatenation with non-constant expressions and SQL keywords.
- `%` modulo formatting or `.format()` on SQL keyword strings.
- Local variables assigned via those dynamic SQL patterns in the same function/module scope.

Static constant SQL strings (and parameterized queries with `?`/`%s` tuples) are
NOT flagged to keep false positives low.

Usage example:
    python3 scripts/08_source_deps_secrets/sql_string_concat_detector.py --input ./src --format json

Limitations & false-positive notes:
- Intra-procedural variable tracking only; cross-function ORM wrappers require manual review.
- Dynamic table/column identifiers safely chosen from an explicit allowlist may trigger
  a `potential` finding; suppress verified safe lines with `# sentinelx: ignore-sql`.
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

TOOL_NAME = "sql_string_concat_detector"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache", "node_modules"}
SQL_SINKS = {"execute", "executemany", "raw", "read_sql", "read_sql_query", "text"}
SQL_VERB_RE = re.compile(r"\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP|ALTER|CREATE|EXEC)\b", re.IGNORECASE)


def _dynamic_sql_reason(node: ast.AST) -> str | None:
    if isinstance(node, ast.JoinedStr):
        literal_text = " ".join(
            part.value for part in node.values if isinstance(part, ast.Constant) and isinstance(part.value, str)
        )
        has_expr = any(isinstance(part, ast.FormattedValue) for part in node.values)
        if has_expr and SQL_VERB_RE.search(literal_text):
            return "f-string SQL construction"
        return None

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts: list[ast.AST] = []

        def collect(cur: ast.AST) -> None:
            if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
                collect(cur.left)
                collect(cur.right)
            else:
                parts.append(cur)

        collect(node)
        has_sql_lit = any(
            isinstance(p, ast.Constant) and isinstance(p.value, str) and SQL_VERB_RE.search(p.value)
            for p in parts
        )
        has_non_const = any(not isinstance(p, ast.Constant) for p in parts)
        if has_sql_lit and has_non_const:
            return "string concatenation (+) SQL construction"
        return None

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) and SQL_VERB_RE.search(node.left.value):
            return "percent (%) formatted SQL construction"
        return None

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        base = node.func.value
        if isinstance(base, ast.Constant) and isinstance(base.value, str) and SQL_VERB_RE.search(base.value):
            return ".format() SQL construction"
        return None

    return None


def _sink_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute) and node.func.attr in SQL_SINKS:
        return node.func.attr
    if isinstance(node.func, ast.Name) and node.func.id in SQL_SINKS:
        return node.func.id
    return None


def scan_source(source: str, file_label: str) -> list[Finding]:
    lines = source.splitlines()
    tree = ast.parse(source, filename=file_label)
    findings: list[Finding] = []

    def emit(line_no: int, sink: str, reason: str, via_var: str | None = None) -> None:
        if 1 <= line_no <= len(lines) and "sentinelx: ignore-sql" in lines[line_no - 1]:
            return
        detail = f"Call `{sink}()` receives query built via {reason}" + (f" (variable `{via_var}`)." if via_var else ".")
        findings.append(
            Finding(
                rule_id="PY-SQL-DYNAMIC-QUERY",
                title=f"Dynamic SQL construction passed to {sink}()",
                severity="high",
                status="potential",
                target=f"{file_label}:{line_no}",
                description=detail,
                remediation="Use parameterized queries / bound parameters (e.g., `?`, `%s`, SQLAlchemy bind params) and allowlist any dynamic identifiers.",
                cwe="CWE-89",
                confidence="medium",
                false_positive_notes="Allowlisted table/column names or trusted internal constants may appear here.",
            )
        )

    def inspect_block(stmts: list[ast.stmt]) -> None:
        tainted_vars: dict[str, str] = {}
        for node in ast.walk(ast.Module(body=stmts, type_ignores=[])):
            # Skip nested function bodies when walking outer scope; handle separately.
            if node is not None and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                reason = _dynamic_sql_reason(node.value)
                if reason:
                    tainted_vars[node.targets[0].id] = reason
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                reason = _dynamic_sql_reason(node.value)
                if reason:
                    tainted_vars[node.target.id] = reason

        # Walk statements in order to match calls inside this block only
        stack: list[ast.AST] = list(stmts)
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inspect_block(cur.body)
                continue
            if isinstance(cur, ast.ClassDef):
                inspect_block(cur.body)
                continue
            if isinstance(cur, ast.Call):
                sink = _sink_name(cur)
                if sink and cur.args:
                    arg0 = cur.args[0]
                    reason = _dynamic_sql_reason(arg0)
                    if reason:
                        emit(getattr(cur, "lineno", 1), sink, reason)
                    elif isinstance(arg0, ast.Name) and arg0.id in tainted_vars:
                        emit(getattr(cur, "lineno", 1), sink, tainted_vars[arg0.id], via_var=arg0.id)
            stack.extend(ast.iter_child_nodes(cur))

    inspect_block(tree.body)
    return findings


def scan_path(target: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*.py")) if not (SKIP_DIRS & set(p.parts))
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            findings.extend(scan_source(fp.read_text(encoding="utf-8"), str(fp)))
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=[
            "Intra-procedural analysis only; does not follow queries passed across functions or modules.",
            "Does not test live endpoints or generate SQL input strings.",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect dynamic non-parameterized SQL query construction via Python AST.")
    parser.add_argument("--input", required=True, help="Python file or directory to scan.")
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
