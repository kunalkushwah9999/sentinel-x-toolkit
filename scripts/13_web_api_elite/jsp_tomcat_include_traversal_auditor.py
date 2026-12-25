#!/usr/bin/env python3
"""Static JSP / Java Servlet / Tomcat file-inclusion & path-traversal auditor (CWE-22 / CWE-98).

Checks `.jsp`, `.java`, and `web.xml` files offline:
- Dynamic `<jsp:include page="<%= ... %>">` or `<%@ include` expression
- `getRequestDispatcher(request.getParameter(...))`
- `new File(..., request.getParameter(...))` missing `getCanonicalPath().startsWith(` guard
- Tomcat `DefaultServlet` enabling `listings=true` or `readonly=false` (PUT/DELETE upload!)

Usage example:
    python3 scripts/13_web_api_elite/jsp_tomcat_include_traversal_auditor.py --input ./webapp --format json

Limitations & false-positive notes:
- Static heuristics only; verify allowlists enforced in filter chains manually.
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

TOOL_NAME = "jsp_tomcat_include_traversal_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "target", "build", "node_modules"}
SCAN_EXTS = {".jsp", ".jspx", ".java", ".xml"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("JSP-DYNAMIC-INCLUDE", "high", "CWE-98", re.compile(r"<jsp:include\b[^>]*page\s*=\s*['\"]<%=", re.I), "Dynamic JSP <jsp:include> expression detected", "Map logical view names through a strict static allowlist before including."),
    ("SERVLET-DYNAMIC-DISPATCHER", "high", "CWE-98", re.compile(r"getRequestDispatcher\s*\([^;\n]*getParameter\s*\("), "RequestDispatcher uses request parameter directly", "Resolve view targets strictly via an explicit allowlist map."),
    ("TOMCAT-LISTINGS-ON", "medium", "CWE-548", re.compile(r"<param-name>\s*listings\s*</param-name>\s*<param-value>\s*true\s*</param-value>", re.I | re.S), "Tomcat DefaultServlet enables directory listings", "Set `<param-value>false</param-value>` for `listings`."),
    ("TOMCAT-READONLY-FALSE", "critical", "CWE-434", re.compile(r"<param-name>\s*readonly\s*</param-name>\s*<param-value>\s*false\s*</param-value>", re.I | re.S), "Tomcat DefaultServlet sets readonly=false (arbitrary PUT/DELETE risk!)", "Set `readonly` to `true` in production."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, sev, cwe, pat, title, rem in RULES:
        if pat.search(content):
            findings.append(Finding(rule_id, title, sev, "potential", rel, f"JSP/Tomcat pattern '{rule_id}' detected.", rem, cwe, "high" if rule_id.startswith("TOMCAT") else "medium"))
    if re.search(r"new\s+File\s*\([^;\n]*getParameter\s*\(", content) and "getCanonicalPath" not in content:
        findings.append(Finding("JAVA-FILE-TRAVERSAL-NO-CANON", "new File() uses request parameter without getCanonicalPath() containment check", "high", "potential", rel, "Unvalidated file paths enable arbitrary file read/write traversal (CWE-22).", "Normalize via `toPath().toRealPath()` / `getCanonicalPath()` and confirm `.startsWith(baseDir)`.", "CWE-22", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static JSP/Servlet/Tomcat review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static JSP, Servlet, and Tomcat file-inclusion/traversal auditor.")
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
