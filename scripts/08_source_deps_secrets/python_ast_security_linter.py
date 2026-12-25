#!/usr/bin/env python3
"""AST-based static security linter for Python source files (stdlib `ast`).

Checks:
- `eval()` / `exec()` usage.
- `subprocess.*(..., shell=True)`.
- `pickle` / `marshal` deserialization calls (`load`, `loads`).
- `yaml.load()` without `SafeLoader` / `CSafeLoader`.
- `verify=False` TLS verification bypass keywords.
- `hashlib.md5()` / `hashlib.sha1()` without `usedforsecurity=False`.

Usage example:
    python3 scripts/08_source_deps_secrets/python_ast_security_linter.py --input ./app --format json

Limitations & false-positive notes:
- Single-file AST inspection does not trace variable aliasing or custom wrappers.
- Test fixtures and intentional non-crypto checksums should be reviewed manually
  (or suppressed inline with `# sentinelx: ignore-ast`).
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

TOOL_NAME = "python_ast_security_linter"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache", "node_modules"}


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _kw_value(node: ast.Call, name: str) -> ast.AST | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def scan_source(source: str, file_label: str) -> list[Finding]:
    lines = source.splitlines()
    tree = ast.parse(source, filename=file_label)
    findings: list[Finding] = []

    def emit(node: ast.AST, rule_id: str, title: str, sev: str, desc: str, rem: str, cwe: str) -> None:
        ln = getattr(node, "lineno", 1)
        if 1 <= ln <= len(lines) and "sentinelx: ignore-ast" in lines[ln - 1]:
            return
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                status="potential",
                target=f"{file_label}:{ln}",
                description=desc,
                remediation=rem,
                cwe=cwe,
                confidence="medium",
                false_positive_notes="AST check flags pattern usage; confirm whether untrusted input can reach the call.",
            )
        )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name in {"eval", "exec"}:
            emit(
                node,
                "PY-AST-EVAL-EXEC",
                f"Dynamic {name}() call detected",
                "high",
                f"Calling `{name}()` executes arbitrary Python code strings.",
                "Replace with `ast.literal_eval()` for data or explicit parsing logic.",
                "CWE-95",
            )
        elif name.startswith("subprocess.") or name in {"Popen", "run", "call", "check_output", "check_call"}:
            shell_kw = _kw_value(node, "shell")
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                emit(
                    node,
                    "PY-AST-SUBPROCESS-SHELL",
                    f"`{name}(..., shell=True)` detected",
                    "high",
                    "Invoking subprocesses via a shell exposes command-injection risks if arguments are dynamic.",
                    "Pass an argument list (`shell=False`) and validate dynamic inputs strictly.",
                    "CWE-78",
                )
        elif name in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"}:
            emit(
                node,
                "PY-AST-UNSAFE-DESER",
                f"Unsafe deserialization call `{name}()`",
                "high",
                f"`{name}()` can execute arbitrary code when processing untrusted data.",
                "Use safe data formats such as JSON for untrusted inputs.",
                "CWE-502",
            )
        elif name == "yaml.load":
            loader_kw = _kw_value(node, "Loader")
            loader_name = ast.unparse(loader_kw) if loader_kw is not None else ""
            if "SafeLoader" not in loader_name and "BaseLoader" not in loader_name:
                emit(
                    node,
                    "PY-AST-YAML-LOAD",
                    "`yaml.load()` called without SafeLoader",
                    "high",
                    "Unsafe YAML loaders can instantiate arbitrary Python objects.",
                    "Use `yaml.safe_load()` or pass `Loader=yaml.SafeLoader`.",
                    "CWE-502",
                )
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            uf_kw = _kw_value(node, "usedforsecurity")
            if not (isinstance(uf_kw, ast.Constant) and uf_kw.value is False):
                emit(
                    node,
                    "PY-AST-WEAK-HASH",
                    f"Weak hash algorithm `{name}()` used",
                    "medium",
                    "MD5 and SHA-1 are unsuitable for cryptographic integrity or password storage.",
                    "Use SHA-256/SHA-3 (or Argon2/scrypt for passwords), or set `usedforsecurity=False` for non-crypto checksums.",
                    "CWE-327",
                )
        verify_kw = _kw_value(node, "verify")
        if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
            emit(
                node,
                "PY-AST-TLS-VERIFY-OFF",
                f"TLS certificate verification disabled (`verify=False`) in `{name}`",
                "high",
                "Disabling TLS verification exposes connections to interception/MITM.",
                "Remove `verify=False` and configure the trusted CA bundle instead.",
                "CWE-295",
            )

    return findings


def scan_path(target: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*.py"))
        if not (SKIP_DIRS & set(p.parts))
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
        limitations=["Single-file AST checks do not perform inter-procedural taint analysis."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run AST-based static security checks on Python source files.")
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
