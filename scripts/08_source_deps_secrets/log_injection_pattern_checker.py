#!/usr/bin/env python3
"""Static scanner for log-injection / log-forging patterns and sensitive data logged verbatim (CWE-117/532).

Uses Python AST for `.py` files (detecting f-strings/concatenation inside `logger.*`/`logging.*`
referencing request inputs or secret variable names!) and regex for JS/Java/Go.

Usage example:
    python3 scripts/08_source_deps_secrets/log_injection_pattern_checker.py --input ./src --format json

Limitations & false-positive notes:
- Structured JSON logging libraries automatically escape CR/LF, lowering log-forging risk;
  however, logging secret/token/password fields remains a CWE-532 exposure risk regardless.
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

TOOL_NAME = "log_injection_pattern_checker"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".java", ".go"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}
REQ_NAMES = {"request", "req", "args", "query", "headers", "params", "username", "user_input"}
SECRET_NAMES = {"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "cookie", "credit_card", "ssn"}
JS_LOG_RE = re.compile(r"\b(?:console|logger|log)\.(?:log|info|warn|error|debug)\s*\(([^)]+)\)")
JS_REQ_RE = re.compile(r"\b(?:req\.query|req\.params|req\.body|req\.headers|request\.getHeader)\b")
JS_SEC_RE = re.compile(r"\b(?:password|passwd|secret|access_?token|api_?key|authorization|cookie)\b", re.I)


def _scan_python(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr.lower() not in LOG_METHODS:
            continue
        recv = ast.unparse(node.func.value).lower() if hasattr(ast, "unparse") else ""
        if "log" not in recv:
            continue
        arg_src = " ".join(ast.unparse(a) for a in node.args) if hasattr(ast, "unparse") else ""
        has_dynamic = any(isinstance(a, (ast.JoinedStr, ast.BinOp)) for a in node.args)
        names = {n.id.lower() for a in node.args for n in ast.walk(a) if isinstance(n, ast.Name)}
        attrs = {n.attr.lower() for a in node.args for n in ast.walk(a) if isinstance(n, ast.Attribute)}
        all_ids = names | attrs

        if all_ids & SECRET_NAMES and "redact" not in arg_src.lower() and "mask" not in arg_src.lower():
            findings.append(Finding("LOG-SENSITIVE-DATA", f"Log call references sensitive identifier(s): {sorted(all_ids & SECRET_NAMES)}", "high", "potential", f"{rel}:{node.lineno}", "Logging passwords, tokens, cookies, or secrets exposes credentials in log stores (CWE-532).", "Redact or omit sensitive fields before logging.", "CWE-532", "medium"))
        elif has_dynamic and (all_ids & REQ_NAMES) and "replace(" not in arg_src and "escape" not in arg_src.lower() and "repr(" not in arg_src:
            findings.append(Finding("LOG-INJECTION-UNSANITIZED", "Log message formats dynamic request/user input without CR/LF neutralization", "medium", "potential", f"{rel}:{node.lineno}", "Unsanitized user input in plain-text logs enables log forging / newline injection (CWE-117).", "Use structured JSON logging or neutralize CR/LF control characters.", "CWE-117", "medium", false_positive_notes="Safe if runtime logger enforces JSON serialization or escapes control chars."))
    return findings


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    if suffix == ".py":
        return _scan_python(content, rel)
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        m = JS_LOG_RE.search(line)
        if not m:
            continue
        arg = m.group(1)
        if JS_SEC_RE.search(arg) and "redact" not in arg.lower():
            findings.append(Finding("LOG-SENSITIVE-DATA", "Log call appears to include sensitive field name", "high", "potential", f"{rel}:{line_no}", "Potential credential/secret exposure in application logs (CWE-532).", "Strip or redact sensitive fields before logging.", "CWE-532", "medium"))
        elif JS_REQ_RE.search(arg) and "replace(" not in arg:
            findings.append(Finding("LOG-INJECTION-UNSANITIZED", "Log call formats request input without visible sanitization", "medium", "potential", f"{rel}:{line_no}", "Verify structured logging escapes control chars to prevent CWE-117 log forging.", "Use structured logger fields (pino/winston JSON) and strip CR/LF.", "CWE-117", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel, fpath.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Cannot detect custom wrapper loggers or runtime JSON formatters configured globally."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan code for log-injection and sensitive-data logging risks.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
