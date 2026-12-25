#!/usr/bin/env python3
"""Python AST auditor for missing multi-tenant / ownership isolation in ORM queries (CWE-639).

Scans Django ORM (`Model.objects.get/filter/all/delete/update`) and SQLAlchemy
(`session.query(Model)...`) calls on sensitive resource models (`Order`, `Invoice`, `Document`,
`Project`, `Payment`, `Message`, `Account`, `Ticket`, `File`, `Report`, `ApiKey`, `Secret`)
when no tenant/owner predicate (`tenant_id`, `org_id`, `organization_id`, `workspace_id`,
`account_id`, `owner_id`, `user_id`, `user=`, `owner=`) appears in the enclosing function!

Usage example:
    python3 scripts/13_web_api_elite/multitenant_isolation_ast_auditor.py \
        --input ./app --format json --fail-on-findings

Limitations & false-positive notes:
- Intra-procedural AST analysis cannot track PostgreSQL RLS policies, Django custom managers,
  or tenant-scoping middleware outside the scanned function.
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

TOOL_NAME = "multitenant_isolation_ast_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "migrations"}
SENSITIVE_MODEL_RE = re.compile(r"(order|invoice|document|doc|project|payment|message|account|ticket|file|report|apikey|secret|record|customer|subscription|wallet)", re.I)
TENANT_KEYWORDS = {"tenant", "tenant_id", "org", "org_id", "organization", "organization_id", "workspace", "workspace_id", "account_id", "owner", "owner_id", "user", "user_id", "created_by", "company_id"}
DJANGO_METHODS = {"get", "filter", "exclude", "all", "first", "delete", "update"}


def _is_test_path(path: Path) -> bool:
    return bool({p.lower() for p in path.parts} & {"test", "tests", "fixtures"}) or path.name.startswith("test_")


def _fn_has_tenant_filter(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.keyword) and node.arg and node.arg.lower().split("__", 1)[0] in TENANT_KEYWORDS:
            return True
        if isinstance(node, ast.Attribute) and node.attr.lower() in TENANT_KEYWORDS:
            return True
    return False


def scan_python(content: str, rel: str, is_test: bool = False) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Only inspect functions that look like request/service handlers taking an ID or request
        arg_names = {a.arg.lower() for a in fn.args.args}
        if not (arg_names & {"request", "req", "id", "pk", "order_id", "invoice_id", "doc_id", "item_id", "file_id", "project_id"} or any(a.endswith("_id") for a in arg_names)):
            continue
        has_scope = _fn_has_tenant_filter(fn)
        if has_scope:
            continue

        for node in ast.walk(fn):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            attr = node.func.attr
            src = ast.unparse(node) if hasattr(ast, "unparse") else ""
            # Django Model.objects.get(id=...) / filter(...)
            if attr in DJANGO_METHODS and ".objects." in src:
                model_part = src.split(".objects.", 1)[0].rsplit(".", 1)[-1]
                if SENSITIVE_MODEL_RE.search(model_part):
                    findings.append(
                        Finding(
                            rule_id="TENANT-ORM-UNSCOPED-QUERY",
                            title=f"ORM query on '{model_part}' lacks tenant/owner filter in '{fn.name}'",
                            severity="low" if is_test else "high",
                            status="potential",
                            target=f"{rel}:{node.lineno}",
                            description=f"`{model_part}.objects.{attr}(...)` runs inside handler `{fn.name}` with no visible tenant/org/owner predicate (BOLA/IDOR risk, CWE-639).",
                            remediation="Scope query explicitly by authenticated `tenant_id`/`org_id`/`owner` (e.g., `.filter(id=item_id, tenant_id=current_tenant)`) or enforce PostgreSQL RLS.",
                            cwe="CWE-639",
                            confidence="low" if is_test else "medium",
                            evidence={"function": fn.name, "model": model_part, "method": attr},
                            false_positive_notes="May be guarded by a custom Django Manager, RLS policy, or upstream dependency.",
                        )
                    )
            # SQLAlchemy session.query(Model)
            elif attr == "query" and node.args and isinstance(node.args[0], ast.Name):
                model_part = node.args[0].id
                if SENSITIVE_MODEL_RE.search(model_part):
                    findings.append(
                        Finding(
                            rule_id="TENANT-SA-UNSCOPED-QUERY",
                            title=f"SQLAlchemy query({model_part}) lacks tenant/owner filter in '{fn.name}'",
                            severity="low" if is_test else "high",
                            status="potential",
                            target=f"{rel}:{node.lineno}",
                            description=f"`session.query({model_part})` appears inside `{fn.name}` with no visible tenant/owner attribute filter (CWE-639).",
                            remediation="Filter strictly by verified `current_user.tenant_id` / `owner_id` before returning or mutating records.",
                            cwe="CWE-639",
                            confidence="low" if is_test else "medium",
                            evidence={"function": fn.name, "model": model_part},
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
            findings.extend(scan_python(fp.read_text(encoding="utf-8", errors="ignore"), rel, is_test=_is_test_path(fp)))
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
        limitations=["Intra-procedural AST scan; cannot observe DB row-level security or global ORM tenant managers."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Python ORM queries for missing multi-tenant/ownership scoping.")
    parser.add_argument("--input", required=True, help="Python file or directory.")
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
