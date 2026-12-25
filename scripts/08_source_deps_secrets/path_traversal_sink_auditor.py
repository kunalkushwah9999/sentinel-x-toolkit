#!/usr/bin/env python3
"""Python AST auditor for path traversal risks in file access and web handler functions.

Flags non-constant paths passed to `open()`, `Path.read_text/read_bytes/write_text/open/unlink`,
`send_file()`, `FileResponse()`, `os.path.join()`, and `shutil.copy*()` when the enclosing
function lacks visible canonical-boundary validation (`is_relative_to`, `commonpath`,
`secure_filename`, `safe_join`, `basename`, or `send_from_directory`).

Usage example:
    python3 scripts/08_source_deps_secrets/path_traversal_sink_auditor.py \
        --input ./app --format json --fail-on-findings

Limitations & false-positive notes:
- Intra-procedural AST analysis cannot track sanitizers defined in called helper functions.
- CLI scripts intentionally opening user-specified local files are expected to trigger potential
  findings unless placed outside web handler context.
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "path_traversal_sink_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 1_500_000

GUARD_NAMES = {
    "secure_filename",
    "safe_join",
    "is_relative_to",
    "commonpath",
    "send_from_directory",
    "basename",
    "validate_path",
    "sanitize_path",
    "resolve_safe_path",
}
PATH_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir"}
WEB_HANDLER_MARKERS = {"route", "get", "post", "put", "patch", "delete", "api_view", "action", "view"}
REQUEST_NAMES = {"request", "req", "args", "query", "params", "filename", "filepath", "user_path", "path"}


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        item for item in sorted(path.rglob("*.py"))
        if not any(part in SKIP_DIRS for part in item.parts)
    ]


def _is_test_path(path: Path) -> bool:
    low = {p.lower() for p in path.parts}
    return bool(low & {"test", "tests", "__tests__", "fixtures"}) or path.name.lower().startswith("test_")


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur: ast.expr = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _expr_is_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant)


def _expr_mentions_request_or_dynamic_join(node: ast.AST) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call):
        cname = _call_name(node)
        if cname in ("os.path.join", "pathlib.Path", "Path") and len(node.args) >= 2:
            return any(not _expr_is_constant(a) for a in node.args[1:])
        if cname.endswith(".get") and isinstance(node.func, ast.Attribute):
            return True
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id.lower() in REQUEST_NAMES:
            return True
        if isinstance(child, ast.Attribute) and child.attr.lower() in {"args", "form", "files", "query_params", "path_params", "get"}:
            return True
    return False


def _fn_is_web_handler(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        txt = ast.unparse(dec).lower() if hasattr(ast, "unparse") else ""
        if any(f".{m}(" in txt or txt.startswith(m) for m in WEB_HANDLER_MARKERS):
            return True
    arg_names = {a.arg.lower() for a in fn.args.args}
    return bool(arg_names & {"request", "req", "filename", "filepath"})


def _fn_guards(fn: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            cname = _call_name(node)
            tail = cname.rsplit(".", 1)[-1]
            if tail in GUARD_NAMES or cname in GUARD_NAMES:
                found.add(tail)
    return found


def _scan_scope(scope: ast.AST, rel_target: str, is_web: bool, is_test: bool) -> list[Finding]:
    findings: list[Finding] = []
    guards = _fn_guards(scope)
    if guards & {"is_relative_to", "commonpath", "safe_join", "send_from_directory", "resolve_safe_path"}:
        return findings

    has_weak_basename_only = "basename" in guards or "secure_filename" in guards
    for node in ast.walk(scope):
        if not isinstance(node, ast.Call):
            continue
        cname = _call_name(node)
        tail = cname.rsplit(".", 1)[-1]
        sink_kind = ""
        target_arg: ast.expr | None = None

        if cname == "open" and node.args:
            sink_kind = "open()"
            target_arg = node.args[0]
        elif tail in {"send_file", "FileResponse"} and node.args:
            sink_kind = f"{tail}()"
            target_arg = node.args[0]
        elif cname in {"os.path.join", "posixpath.join"} and len(node.args) >= 2:
            if any(not _expr_is_constant(a) for a in node.args[1:]):
                sink_kind = f"{cname}()"
                target_arg = node.args[1]
        elif tail in PATH_METHODS and isinstance(node.func, ast.Attribute):
            # Ignore dict/zipfile/etc unless receiver looks like a path expr
            recv = node.func.value
            if isinstance(recv, ast.Call) and _call_name(recv).endswith("Path"):
                sink_kind = f"Path.{tail}()"
                target_arg = recv
            elif isinstance(recv, ast.Name) and any(tok in recv.id.lower() for tok in ("path", "file", "target", "dest", "fp")):
                sink_kind = f".{tail}()"
                target_arg = recv
        elif cname in {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move"} and len(node.args) >= 2:
            sink_kind = f"{cname}()"
            target_arg = node.args[1] if _expr_is_constant(node.args[0]) else node.args[0]

        if not sink_kind or target_arg is None or _expr_is_constant(target_arg):
            continue

        # Require either web context or dynamic/request-like path expression to keep noise low
        looks_risky = _expr_mentions_request_or_dynamic_join(target_arg) or (isinstance(target_arg, ast.Name) and target_arg.id.lower() in REQUEST_NAMES)
        if not is_web and not looks_risky:
            continue
        if has_weak_basename_only and tail not in {"send_file", "FileResponse"}:
            # basename/secure_filename strongly reduces traversal unless combined with symlink escapes
            continue

        sev = "high" if is_web and sink_kind in {"send_file()", "FileResponse()", "open()"} else "medium"
        if is_test:
            sev = "low"
        findings.append(
            Finding(
                rule_id="PY-PATH-TRAVERSAL-SINK",
                title=f"Unvalidated dynamic path passed to {sink_kind}",
                severity=sev,
                status="potential",
                target=f"{rel_target}:{node.lineno}",
                description=(
                    f"{sink_kind} receives a non-constant path without visible canonical boundary checks "
                    "(e.g., Path.resolve().is_relative_to(BASE_DIR), werkzeug.utils.safe_join, or send_from_directory)."
                ),
                remediation="Resolve paths canonically with Path.resolve(strict=False) and enforce `.is_relative_to(ALLOWED_ROOT)` (or use Flask's `send_from_directory`).",
                cwe="CWE-22",
                confidence="low" if is_test else ("high" if is_web and looks_risky else "medium"),
                evidence={"line": node.lineno, "sink": sink_kind, "web_handler": is_web},
                false_positive_notes="Path may be validated in a caller or helper function outside AST scope."
                + (" Located in test/fixture file." if is_test else ""),
            )
        )
    return findings


def scan_python(content: str, rel_target: str, is_test: bool = False) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_web = _fn_is_web_handler(node)
            findings.extend(_scan_scope(node, rel_target, is_web=is_web, is_test=is_test))
    # Module-level risky calls (not already inside functions)
    mod_calls = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    if mod_calls:
        fake_mod = ast.Module(body=mod_calls, type_ignores=[])
        findings.extend(_scan_scope(fake_mod, rel_target, is_web=False, is_test=is_test))
    # Deduplicate same line + sink
    dedup: dict[tuple[str, str], Finding] = {}
    for item in findings:
        key = (item.target, str(item.evidence.get("sink", "")))
        dedup[key] = item
    return list(dedup.values())


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    skipped_large = 0
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_python(text, rel, is_test=_is_test_path(fpath)))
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
        metadata={
            "files_scanned": len(files) - skipped_large,
            "skipped_large_files": skipped_large,
        },
        limitations=[
            "Python AST intra-procedural analysis only; does not trace across modules or frameworks using custom request injectors.",
            "Does not follow symlinks at runtime (pair with symlink_escape_auditor.py).",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Python AST auditor for path traversal risks (CWE-22).")
    parser.add_argument("--input", required=True, help="Python file or directory to scan.")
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
    sys.exit(main())
