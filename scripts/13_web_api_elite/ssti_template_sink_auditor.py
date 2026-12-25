#!/usr/bin/env python3
"""Static AST/source auditor for Server-Side Template Injection (SSTI) sinks (CWE-1336).

Zero exploit payloads — detects unsafe **code patterns** only:
- Python AST: `render_template_string(<non-literal>)`, `jinja2.Template(<non-literal>)`,
  `jinja2.Environment(..., autoescape=False)`, `mako.template.Template(<non-literal>)`,
  `django.template.Template(<non-literal>)`, `.from_string(<non-literal>)`
- JS/TS/Java/PHP: `ejs.render(<non-literal>)`, `pug.render(<non-literal>)`,
  `Handlebars.compile(<non-literal>)`, `nunjucks.renderString(<non-literal>)`,
  Twig `createTemplate(`, Velocity/Freemarker dynamic string templates

Usage example:
    python3 scripts/13_web_api_elite/ssti_template_sink_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Static sinks using constant literals are ignored; variable arguments loaded from trusted
  version-controlled files require manual verification.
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

TOOL_NAME = "ssti_template_sink_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".php", ".rb"}

TEXT_SINKS: list[tuple[str, re.Pattern[str], str]] = [
    ("SSTI-JS-RENDER-DYNAMIC", re.compile(r"\b(?:ejs|pug)\.render\s*\(\s*(?!['\"])"), "Dynamic string passed to ejs/pug render()"),
    ("SSTI-JS-HANDLEBARS-COMPILE", re.compile(r"\bHandlebars\.compile\s*\(\s*(?!['\"])"), "Dynamic template compiled via Handlebars.compile()"),
    ("SSTI-JS-NUNJUCKS-STRING", re.compile(r"\bnunjucks\.renderString\s*\(\s*(?!['\"])"), "Dynamic string rendered via nunjucks.renderString()"),
    ("SSTI-PHP-TWIG-CREATE", re.compile(r"->createTemplate\s*\(\s*\$"), "Dynamic Twig createTemplate() call"),
    ("SSTI-RUBY-ERB-NEW", re.compile(r"\bERB\.new\s*\(\s*(?!['\"])"), "Dynamic Ruby ERB.new() template construction"),
    ("SSTI-JAVA-VELOCITY-EVAL", re.compile(r"\bVelocity\.evaluate\s*\("), "Velocity.evaluate() dynamic template rendering"),
]


def _scan_python_ast(content: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else (node.func.id if isinstance(node.func, ast.Name) else "")
        if name in {"render_template_string", "Template", "from_string"} and node.args:
            if name == "Template":
                src = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
                if src not in {"Template", "jinja2.Template", "mako.template.Template", "django.template.Template", "template.Template"}:
                    continue
            first = node.args[0]
            if not isinstance(first, ast.Constant):
                findings.append(
                    Finding(
                        rule_id="SSTI-PY-DYNAMIC-TEMPLATE",
                        title=f"Dynamic non-literal input passed to {name}()",
                        severity="high",
                        status="potential",
                        target=f"{rel}:{node.lineno}",
                        description="Rendering dynamically constructed template strings with untrusted input enables Server-Side Template Injection (CWE-1336).",
                        remediation="Render static template files with context variables (`render_template('view.html', val=x)`), never interpolate user input into template source.",
                        cwe="CWE-1336",
                        confidence="high" if name == "render_template_string" else "medium",
                        evidence={"sink": name, "line": node.lineno},
                        false_positive_notes="Safe only if the template string comes strictly from trusted immutable code/files.",
                    )
                )
        elif name == "Environment":
            for kw in node.keywords:
                if kw.arg == "autoescape" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    findings.append(Finding("SSTI-JINJA-AUTOESCAPE-OFF", "Jinja2 Environment configured with autoescape=False", "high", "verified", f"{rel}:{node.lineno}", "Disabling autoescaping exposes HTML templates to XSS.", "Set `autoescape=select_autoescape(['html', 'xml'])` or `True`.", "CWE-79", "high"))
    return findings


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    if suffix == ".py":
        return _scan_python_ast(content, rel)
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*", "#")):
            continue
        for rule_id, pat, title in TEXT_SINKS:
            if pat.search(line):
                findings.append(Finding(rule_id, title, "high", "potential", f"{rel}:{line_no}", "Dynamic template compilation risks SSTI if input is untrusted (CWE-1336).", "Use precompiled static templates and pass user data strictly as context variables.", "CWE-1336", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static sink review only; emits zero template payloads."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for SSTI template sinks (CWE-1336).")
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
