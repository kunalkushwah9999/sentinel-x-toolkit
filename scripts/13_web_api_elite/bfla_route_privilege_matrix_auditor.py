#!/usr/bin/env python3
"""Python AST auditor for BFLA — missing auth/role decorators on Flask/FastAPI/Django routes.

Inspects route handlers (`@app.route`, `@router.post/put/patch/delete/get`, `@api_view`) for:
- Missing authentication/role decorator or `Depends(get_current_user / require_role / ...)`
- Higher severity for state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) and sensitive
  route names (`/admin`, `/internal`, `/users`, `/billing`, `/refund`, `/roles`, `/export`, `/delete`)
- Allows public exemptions explicitly named (`/health`, `/login`, `/signup`, `/register`, `/public`, `/docs`)

Usage example:
    python3 scripts/13_web_api_elite/bfla_route_privilege_matrix_auditor.py \
        --input ./api --format json --fail-on-findings

Limitations & false-positive notes:
- Global router-level `dependencies=[...]` or middleware auth checks outside the function definition
  are not visible to single-function AST checks.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path
from typing import Any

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

TOOL_NAME = "bfla_route_privilege_matrix_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
ROUTE_METHODS = {"route", "get", "post", "put", "patch", "delete", "api_view"}
AUTH_MARKERS = re.compile(r"(login_required|auth_required|jwt_required|permission_required|permission_classes|require_role|require_admin|admin_required|roles_required|scopes|security|get_current_user|get_current_admin|current_user|authorize|verify_token|IsAuthenticated|IsAdminUser)", re.I)
PUBLIC_PATH_RE = re.compile(r"/(health|healthz|ready|ping|login|signin|logout|signup|register|public|webhook|callback|docs|openapi|version)(?:/|$)", re.I)
SENSITIVE_PATH_RE = re.compile(r"/(admin|internal|roles?|perms?|privileges?|billing|refund|payout|users?|delete|export|audit|settings|config|impersonat)(?:/|$)", re.I)


def _extract_route_info(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str] | None:
    for dec in fn.decorator_list:
        txt = ast.unparse(dec) if hasattr(ast, "unparse") else ""
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr.lower() in ROUTE_METHODS:
            method = dec.func.attr.upper()
            path = ""
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                path = dec.args[0].value
            if method == "ROUTE":
                m_meth = re.search(r"methods=\[([^\]]+)\]", txt)
                method = m_meth.group(1).replace("'", "").replace('"', "") if m_meth else "GET"
            return method, path or f"/{fn.name}"
    return None


def scan_python(content: str, rel: str) -> tuple[list[dict[str, Any]], list[Finding]]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return [], []
    matrix: list[dict[str, Any]] = []
    findings: list[Finding] = []

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        rinfo = _extract_route_info(fn)
        if not rinfo:
            continue
        method, path = rinfo
        dec_src = " ".join(ast.unparse(d) for d in fn.decorator_list) if hasattr(ast, "unparse") else ""
        sig_src = ast.unparse(fn.args) if hasattr(ast, "unparse") else ""
        body_src = ast.unparse(fn) if hasattr(ast, "unparse") else ""
        has_auth = bool(AUTH_MARKERS.search(dec_src) or AUTH_MARKERS.search(sig_src))
        is_pub = bool(PUBLIC_PATH_RE.search(path))
        is_sens = bool(SENSITIVE_PATH_RE.search(path))
        is_write = any(m in method.upper() for m in ("POST", "PUT", "PATCH", "DELETE"))
        has_body_role_check = bool(re.search(r"\b(?:is_admin|role|has_perm|check_permission|authorize)\b", body_src, re.I))

        matrix.append({"file": rel, "line": fn.lineno, "function": fn.name, "method": method, "path": path, "has_explicit_auth": has_auth, "sensitive": is_sens})
        if not has_auth and not is_pub:
            if is_sens:
                sev = "high"
                rule = "BFLA-SENSITIVE-ROUTE-NO-AUTH"
            elif is_write:
                sev = "medium"
                rule = "BFLA-WRITE-ROUTE-NO-AUTH"
            else:
                sev = "low"
                rule = "BFLA-ROUTE-NO-AUTH-DECORATOR"
            if has_body_role_check:
                sev = "low"
            findings.append(
                Finding(
                    rule_id=rule,
                    title=f"Route '{method} {path}' ({fn.name}) lacks explicit auth/role guard",
                    severity=sev,
                    status="potential",
                    target=f"{rel}:{fn.lineno}",
                    description="No authentication or role-check decorator/dependency detected (OWASP API5:2023 BFLA).",
                    remediation="Attach explicit authentication and function-level role/permission checks directly on the route or router.",
                    cwe="CWE-862",
                    confidence="medium" if is_sens else "low",
                    evidence={"method": method, "path": path, "function": fn.name, "inline_role_hint": has_body_role_check},
                    false_positive_notes="Router-level `dependencies=[...]` or global auth middleware may protect this route.",
                )
            )
    return matrix, findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.py")) if not any(part in SKIP_DIRS for part in p.parts)
    ]
    all_matrix: list[dict[str, Any]] = []
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            mx, fl = scan_python(fp.read_text(encoding="utf-8", errors="ignore"), rel)
            all_matrix.extend(mx)
            findings.extend(fl)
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
        metadata={"files_scanned": len(files), "routes_mapped": len(all_matrix), "route_matrix": all_matrix},
        limitations=["Single-function AST check; inspect APIRouter/Blueprint-level middleware separately."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Python API route decorators for BFLA missing auth/role guards.")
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
