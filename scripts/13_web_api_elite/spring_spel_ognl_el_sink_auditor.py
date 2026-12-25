#!/usr/bin/env python3
"""Static Java expression-language & code-injection sink auditor (SpEL/OGNL/EL/Groovy).

Zero exploit payloads — detects high-impact JVM expression sinks offline:
- Spring SpEL: `SpelExpressionParser`, `.parseExpression(` without `SimpleEvaluationContext`
- OGNL: `Ognl.getValue(` / `Ognl.setValue(`
- EL: `createValueExpression(` / `ExpressionFactory`
- Groovy: `GroovyShell.evaluate(`, `Eval.me(`
- Velocity / FreeMarker template evaluation of dynamic string sources

Usage example:
    python3 scripts/13_web_api_elite/spring_spel_ognl_el_sink_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Constant developer-authored expressions are safe; verify whether input comes from requests.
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

TOOL_NAME = "spring_spel_ognl_el_sink_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "target", "build", ".gradle", "node_modules"}
SCAN_EXTS = {".java", ".kt", ".groovy"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("JVM-SPEL-UNSAFE-EVAL", "critical", re.compile(r"\b(?:parseExpression|SpelExpressionParser)\s*\("), "Spring SpEL expression parser detected (verify SimpleEvaluationContext!)", "Never parse untrusted input as SpEL; if needed use `SimpleEvaluationContext.forReadOnlyDataBinding()`."),
    ("JVM-OGNL-EVAL", "critical", re.compile(r"\bOgnl\.(?:getValue|setValue)\s*\("), "OGNL expression evaluation detected", "Eliminate dynamic OGNL evaluation on untrusted data."),
    ("JVM-EL-FACTORY-EVAL", "high", re.compile(r"\b(?:createValueExpression|ExpressionFactory\.newInstance)\s*\("), "Java EL dynamic expression factory detected", "Avoid interpolating user data into EL strings."),
    ("JVM-GROOVY-EVAL", "critical", re.compile(r"\b(?:GroovyShell|Eval\.me|ScriptEngineManager)\b"), "Dynamic JVM scripting/Groovy evaluation detected", "Replace dynamic script execution with structured allowlisted logic."),
    ("JVM-FREEMARKER-VELOCITY", "high", re.compile(r"(?:new\s+Template\s*\([^;\n]*StringReader|Velocity\.evaluate\s*\()"), "Dynamic FreeMarker/Velocity template compilation from string detected", "Load only static pre-approved template files and pass data strictly as model variables."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    has_simple_ctx = "SimpleEvaluationContext" in content
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if rule_id == "JVM-SPEL-UNSAFE-EVAL" and has_simple_ctx:
                continue
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"JVM expression/script sink '{rule_id}' detected (CWE-917/94).", rem, "CWE-917", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static JVM sink scan only; zero payloads generated."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Java SpEL/OGNL/EL/Groovy expression-injection auditor.")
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
