#!/usr/bin/env python3
"""Python AST auditor for IDOR/BOLA object-ID parameter binding gaps (CWE-639 / API1).

Finds Flask, FastAPI, and Django route handlers that accept sensitive object identifier
parameters (e.g., `user_id`, `account_id`, `order_id`, `invoice_id`, `doc_id`, `tenant_id`,
`org_id`, `wallet_id`) and perform object fetches (`.get`, `.filter`, `.find`, `SELECT`)
WITHOUT visibly referencing an authenticated principal/ownership guard (`current_user`,
`request.user`, `g.user`, `owner_id`, `check_object_permissions`, `authorize`).

Usage example:
    python3 scripts/13_web_api_elite/idor_parameter_binding_ast_auditor.py --input ./api --format json

Limitations & false-positive notes:
- Intra-function AST review cannot trace ownership checks performed inside custom service
  helpers or database Row-Level Security (RLS) policies; verify reported routes manually.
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

TOOL_NAME = "idor_parameter_binding_ast_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
ROUTE_DEC_RE = re.compile(r"(?:\.(?:route|get|post|put|patch|delete|api_view)|@api_view|action)", re.I)
OBJ_ID_ARG_RE = re.compile(r"(?:^|_)(?:user|account|order|invoice|doc|document|file|tenant|org|project|wallet|payment|ticket|member|profile|record)_id$", re.I)
DB_FETCH_RE = re.compile(r"(?:\.objects\.get\s*\(|\.objects\.filter\s*\(|get_object_or_404|\.query\s*\(|\.get\s*\(|select\s*\()", re.I)
OWNERSHIP_GUARD_RE = re.compile(r"(?:owner_id|owner\s*==|owner\s*!=|check_object_permissions|has_permission|has_role|is_admin|authorize|verify_owner|assert_owner|current_user\.id|request\.user\.id|g\.user\.id|user_id\s*==\s*(?:current_user|request\.user|g\.user)|tenant_id\s*==)", re.I)


def scan_python(content: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decs = [ast.unparse(d) for d in node.decorator_list] if hasattr(ast, "unparse") else []
        is_route = any(ROUTE_DEC_RE.search(d) for d in decs)
        arg_names = [a.arg for a in node.args.args]
        id_args = [a for a in arg_names if OBJ_ID_ARG_RE.search(a)]
        if not (is_route and id_args):
            continue
        src = ast.unparse(node) if hasattr(ast, "unparse") else ""
        if DB_FETCH_RE.search(src) and not OWNERSHIP_GUARD_RE.search(src):
            findings.append(
                Finding(
                    rule_id="IDOR-AST-MISSING-OWNERSHIP-GUARD",
                    title=f"Route '{node.name}' takes {id_args} and fetches data without visible ownership check",
                    severity="high",
                    status="potential",
                    target=f"{rel}:{node.lineno}",
                    description=f"Handler `{node.name}` accepts object ID parameter(s) {id_args} with no visible principal/owner/tenant comparison (OWASP API1:2023 / CWE-639).",
                    remediation="Scope queries directly by `owner_id=current_user.id` (or `tenant_id=current_user.tenant_id`) and return 403/404 when ownership fails.",
                    cwe="CWE-639",
                    confidence="medium",
                    evidence={"function": node.name, "id_params": id_args},
                    false_positive_notes="Safe if ownership is verified inside a called service/policy layer or via PostgreSQL RLS.",
                )
            )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.py")) if not any(part in SKIP_DIRS for part in p.parts)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_python(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static-ast",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Intra-function AST check; cross-module permission helpers are not resolved automatically."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Python AST auditor for IDOR/BOLA object-ID binding gaps.")
    parser.add_argument("--input", required=True, help="Python file or directory to audit.")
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
