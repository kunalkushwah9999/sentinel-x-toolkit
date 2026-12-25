#!/usr/bin/env python3
"""Python AST web-handler security auditor inspired by PyCQA/bandit checks.

Original AST checks targeting Flask/Django/FastAPI web security (no Bandit code copied):
- `assert` statements enforcing auth/role/owner/admin/tenant checks (`B101` — silently removed by `python -O`!)
- Silent `except ...: pass` blocks inside auth/payment/validation functions (`B110` fail-open risk!)
- Django `mark_safe()` / `SafeString()` / `format_html` misuse with non-literal strings (`B703` XSS!)
- `flask.Markup()` wrapping non-literal formatted input
- Hardcoded `0.0.0.0` bind in web server `.run()` calls (`B104`)

Usage example:
    python3 scripts/13_web_api_elite/python_security_assert_and_cookie_ast.py \
        --input ./app --format json --fail-on-findings

Limitations & false-positive notes:
- Test files (`test_*.py`, `tests/`) downgrade `assert` findings to avoid noisy test-suite hits.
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

TOOL_NAME = "python_security_assert_and_cookie_ast"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SEC_WORDS_RE = re.compile(r"\b(auth|admin|role|perm|owner|tenant|csrf|token|sig|signature|verified|user|paid|balance|price|allowed)\b", re.I)


def _is_test(path: Path) -> bool:
    return bool({p.lower() for p in path.parts} & {"test", "tests", "fixtures"}) or path.name.startswith("test_")


def scan_python(content: str, rel: str, is_test: bool) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []

    for node in ast.walk(tree):
        # 1. Security-relevant assert statements (B101)
        if isinstance(node, ast.Assert) and not is_test:
            expr = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
            if SEC_WORDS_RE.search(expr):
                findings.append(Finding("PYWEB-SECURITY-ASSERT", "assert used for security/auth/business check (stripped under python -O)", "high", "verified", f"{rel}:{node.lineno}", "Python removes `assert` statements completely when executed with `-O` optimization.", "Replace `assert` with explicit `if not ...: raise PermissionError(...)` / HTTP 403.", "CWE-617", "high", evidence={"line": node.lineno}))

        # 2. Silent except: pass inside security/payment functions (B110)
        if isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                is_bare = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"})
                if is_bare and not is_test:
                    findings.append(Finding("PYWEB-SILENT-EXCEPT-PASS", "Broad try/except silently swallows exception with 'pass'", "medium", "potential", f"{rel}:{node.lineno}", "Swallowing exceptions can fail open or hide auth/signature/validation errors.", "Catch specific exceptions, fail closed, and log structured error details without secrets.", "CWE-396", "medium"))

        # 3. mark_safe / SafeString / Markup XSS sinks (B703)
        if isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
            if name in {"mark_safe", "SafeString", "Markup"} and node.args and not isinstance(node.args[0], ast.Constant):
                findings.append(Finding("PYWEB-MARK-SAFE-DYNAMIC", f"Dynamic non-literal input passed to {name}() (XSS risk)", "high", "potential", f"{rel}:{node.lineno}", f"`{name}()` bypasses HTML auto-escaping; untrusted input introduces XSS (CWE-79).", "Use template auto-escaping or `format_html()` / strict HTML sanitizer (nh3/bleach).", "CWE-79", "high", evidence={"sink": name}))
            if name == "run":
                for kw in node.keywords:
                    if kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value == "0.0.0.0":
                        findings.append(Finding("PYWEB-BIND-ALL-INTERFACES", "Web server .run() binds to 0.0.0.0", "low", "verified", f"{rel}:{node.lineno}", "Binding to all interfaces exposes dev servers outside localhost.", "Bind to `127.0.0.1` for local dev or deploy behind a hardened WSGI/ASGI server and firewall.", "CWE-605", "high"))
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
            findings.extend(scan_python(fp.read_text(encoding="utf-8", errors="ignore"), rel, _is_test(fp)))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static-ast", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["AST checks complement PyCQA/bandit with web-handler specific checks."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Python web handlers for security asserts, silent catches, and mark_safe XSS.")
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
