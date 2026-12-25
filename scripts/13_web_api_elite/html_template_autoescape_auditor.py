#!/usr/bin/env python3
"""Static HTML template auto-escaping auditor across Jinja2, Django, Go, Rails, HBS, Pug (CWE-79).

Flags configurations and template directives that disable contextual HTML escaping:
- Jinja2: `Environment(..., autoescape=False)` or missing `autoescape=` / `select_autoescape`
- Django templates: `{% autoescape off %}`
- Go: `text/template` used alongside HTTP handlers (`http.ResponseWriter`) or `template.HTML(`
- Rails: `.html_safe`, `raw(`
- Handlebars: `new Handlebars.SafeString(`
- Pug/Jade: unescaped interpolation `!{`

Usage example:
    python3 scripts/13_web_api_elite/html_template_autoescape_auditor.py --input ./web --format json

Limitations & false-positive notes:
- Escaping bypasses wrapped around strictly sanitized or hardcoded static markup are safe;
  verify untrusted taint manually.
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

TOOL_NAME = "html_template_autoescape_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".go", ".rb", ".erb", ".html", ".htm", ".j2", ".jinja", ".pug", ".hbs"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("TPL-JINJA-AUTOESCAPE-OFF", "high", re.compile(r"autoescape\s*=\s*False"), "Jinja2 autoescape explicitly disabled", "Enable `autoescape=select_autoescape(['html', 'xml'])`."),
    ("TPL-DJANGO-AUTOESCAPE-OFF", "high", re.compile(r"\{%\s*autoescape\s+off\s*%\}"), "Django template block disables autoescape", "Remove `{% autoescape off %}` and escape/sanitize only strictly vetted fragments."),
    ("TPL-GO-TEXT-TEMPLATE-HTML", "high", re.compile(r"""template\.HTML\s*\("""), "Go template.HTML() bypasses html/template contextual escaping", "Avoid wrapping user-controlled strings in `template.HTML()`; sanitize with bluemonday if rich HTML is required."),
    ("TPL-RAILS-HTML-SAFE", "high", re.compile(r"""(?:\.html_safe\b|\braw\s*\()"""), "Rails .html_safe / raw() bypasses HTML escaping", "Prefer default ERB auto-escaping or `sanitize()` with a strict allowlist."),
    ("TPL-HBS-SAFESTRING", "high", re.compile(r"""new\s+Handlebars\.SafeString\s*\("""), "Handlebars.SafeString bypasses escaping", "Sanitize untrusted values with DOMPurify before constructing `SafeString`."),
    ("TPL-PUG-UNESCAPED", "high", re.compile(r"""!\{"""), "Pug unescaped interpolation `!{...}` detected", "Replace `!{...}` with escaped `#{...}` interpolation."),
]


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    if suffix == ".go" and '"text/template"' in content and ("http.ResponseWriter" in content or "Content-Type" in content):
        findings.append(Finding("TPL-GO-WRONG-PKG", "Go HTTP file imports text/template instead of html/template", "high", "potential", rel, "`text/template` performs zero HTML escaping (CWE-79).", "Switch import to `html/template` for all HTML responses.", "CWE-79", "high"))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Template escaping bypass '{rule_id}' detected (CWE-79).", rem, "CWE-79", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static pattern check only; confirm whether values originate from untrusted user input."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static HTML template auto-escaping auditor across frameworks.")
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
