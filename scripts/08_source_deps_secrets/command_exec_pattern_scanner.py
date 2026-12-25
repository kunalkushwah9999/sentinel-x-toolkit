#!/usr/bin/env python3
"""Static scanner for unsafe OS command-execution patterns in Python (AST) and JS/TS.

Python AST checks:
- `os.system()`, `os.popen()`, `asyncio.create_subprocess_shell()`.
- `subprocess.Popen/run/call/check_output/check_call(..., shell=True)` with non-literal commands.
- Alias-aware import resolution (`from os import system as run_cmd`).

JS/TS checks:
- `child_process.exec()` / `execSync()` with template literals or `+` concatenation.

Usage example:
    python3 scripts/08_source_deps_secrets/command_exec_pattern_scanner.py --input ./src --format json

Limitations & false-positive notes:
- Constant literal shell strings are lowered to `info`/`low` to cut noise; review
  dynamic arguments manually or suppress verified safe lines with `# sentinelx: ignore-cmd`.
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

TOOL_NAME = "command_exec_pattern_scanner"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache", "node_modules"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx"}
JS_EXEC_RE = re.compile(r"\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+)")


def scan_python(source: str, file_label: str) -> list[Finding]:
    lines = source.splitlines()
    tree = ast.parse(source, filename=file_label)
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def resolve(node: ast.Call) -> str:
        f = node.func
        if isinstance(f, ast.Name):
            return aliases.get(f.id, f.id)
        if isinstance(f, ast.Attribute):
            parts = [f.attr]
            cur = f.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                return ".".join([aliases.get(cur.id, cur.id), *reversed(parts)])
        return ""

    def emit(ln: int, rule_id: str, title: str, sev: str, desc: str) -> None:
        if 1 <= ln <= len(lines) and "sentinelx: ignore-cmd" in lines[ln - 1]:
            return
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                status="potential",
                target=f"{file_label}:{ln}",
                description=desc,
                remediation="Avoid invoking a shell; pass a static executable + argument list (`shell=False`) and strictly validate dynamic values.",
                cwe="CWE-78",
                confidence="high" if sev == "high" else "medium",
                false_positive_notes="Constant internal commands without untrusted input are lower risk.",
            )
        )

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fq = resolve(node)
        ln = getattr(node, "lineno", 1)
        is_const = bool(node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str))
        if fq in {"os.system", "os.popen", "asyncio.create_subprocess_shell"}:
            emit(ln, "CMD-PY-SHELL-API", f"Shell-executing call `{fq}()`", "low" if is_const else "high", f"Call `{fq}()` executes via OS shell ({'constant string' if is_const else 'dynamic argument'}).")
        elif fq.startswith("subprocess.") and fq.rsplit(".", 1)[-1] in {"run", "Popen", "call", "check_output", "check_call"}:
            shell_kw = next((k.value for k in node.keywords if k.arg == "shell"), None)
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                emit(ln, "CMD-PY-SUBPROCESS-SHELL", f"`{fq}(..., shell=True)` detected", "low" if is_const else "high", f"Subprocess shell mode enabled ({'constant string' if is_const else 'dynamic argument'}).")
    return findings


def scan_js(source: str, file_label: str) -> list[Finding]:
    findings: list[Finding] = []
    for ln, line in enumerate(source.splitlines(), 1):
        if "sentinelx: ignore-cmd" in line or line.strip().startswith("//"):
            continue
        if JS_EXEC_RE.search(line):
            findings.append(
                Finding(
                    rule_id="CMD-JS-EXEC-DYNAMIC",
                    title="Dynamic command string passed to exec/execSync",
                    severity="high",
                    status="potential",
                    target=f"{file_label}:{ln}",
                    description="Template interpolation or concatenation inside `exec`/`execSync` risks OS command injection.",
                    remediation="Use `execFile()` / `spawn()` with explicit argument arrays and no shell.",
                    cwe="CWE-78",
                    confidence="medium",
                )
            )
    return findings


def scan_path(target: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if p.is_file() and not (SKIP_DIRS & set(p.parts)) and (p.suffix.lower() == ".py" or p.suffix.lower() in JS_EXTS)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
            findings.extend(scan_python(text, str(fp)) if fp.suffix.lower() == ".py" else scan_js(text, str(fp)))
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
        limitations=["Static scan does not trace taint across separate modules."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan Python and JS/TS code for unsafe OS command execution.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
