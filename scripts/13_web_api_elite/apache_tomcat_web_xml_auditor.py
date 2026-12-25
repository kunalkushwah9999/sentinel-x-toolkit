#!/usr/bin/env python3
"""Safe defusedxml Java Servlet / Tomcat web.xml security auditor (CWE-614 / CWE-1004 / CWE-209).

Inspects `web.xml` deployment descriptors offline:
- Missing `<http-only>true</http-only>` or `<secure>true</secure>` under `<cookie-config>`
- Excessive `<session-timeout>` (> 60 minutes)
- Missing `<error-page>` mappings (risks default container stack-trace pages)
- `<security-constraint>` restricting only specific `<http-method>` verbs (verb-tampering bypass!)

Usage example:
    python3 scripts/13_web_api_elite/apache_tomcat_web_xml_auditor.py --input WEB-INF/web.xml --format json

Limitations & false-positive notes:
- Reverse-proxy cookie rewriting or container global `web.xml` defaults may supplement app settings.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "apache_tomcat_web_xml_auditor"
TOOL_VERSION = "0.1.0"


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def audit_web_xml(path: Path) -> ToolReport:
    from defusedxml import ElementTree as SafeET

    started = utc_now_iso()
    root = SafeET.parse(str(path)).getroot()
    findings: list[Finding] = []
    http_only = secure = has_err = False
    timeout_val: int | None = None
    has_http_method_constraint = False

    for elem in root.iter():
        ln = _local(elem.tag)
        txt = (elem.text or "").strip().lower()
        if ln == "http-only" and txt == "true":
            http_only = True
        elif ln == "secure" and txt == "true":
            secure = True
        elif ln == "error-page":
            has_err = True
        elif ln == "session-timeout" and txt.isdigit():
            timeout_val = int(txt)
        elif ln == "http-method":
            has_http_method_constraint = True

    if not http_only:
        findings.append(Finding("WEBXML-COOKIE-NO-HTTPONLY", "web.xml omits <http-only>true</http-only> in session cookie-config", "high", "verified", path.name, "Session cookies missing HttpOnly are readable by JavaScript (CWE-1004).", "Set `<cookie-config><http-only>true</http-only><secure>true</secure></cookie-config>`.", "CWE-1004", "high"))
    if not secure:
        findings.append(Finding("WEBXML-COOKIE-NO-SECURE", "web.xml omits <secure>true</secure> in session cookie-config", "high", "verified", path.name, "Session cookies missing Secure can travel over plaintext HTTP (CWE-614).", "Enable `<secure>true</secure>` under `<cookie-config>`.", "CWE-614", "high"))
    if timeout_val is not None and timeout_val > 60:
        findings.append(Finding("WEBXML-LONG-SESSION-TIMEOUT", f"web.xml sets session-timeout={timeout_val} min (> 60)", "low", "verified", path.name, "Long idle session timeouts widen session-hijack exposure.", "Reduce `<session-timeout>` to <= 30–60 minutes for sensitive apps.", "CWE-613", "high"))
    if not has_err:
        findings.append(Finding("WEBXML-NO-ERROR-PAGE", "web.xml defines no custom <error-page> handlers", "low", "verified", path.name, "Default container error pages can reveal server versions or stack traces.", "Configure generic `<error-page>` handlers for 403/404/500.", "CWE-209", "medium"))
    if has_http_method_constraint:
        findings.append(Finding("WEBXML-HTTP-METHOD-CONSTRAINT", "web.xml security-constraint names explicit <http-method> (verify unlisted verbs denied!)", "medium", "potential", path.name, "Listing specific verbs in `<web-resource-collection>` can leave unlisted HTTP methods unprotected (verb tampering!).", "Omit `<http-method>` to cover all verbs, or add `<http-method-omission>` carefully with deny-by-default.", "CWE-749", "medium"))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-web-xml", str(path), started, utc_now_iso(), findings, {"session_timeout": timeout_val}, ["XXE-safe defusedxml parser; offline deployment-descriptor check only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Java/Tomcat web.xml offline via defusedxml.")
    parser.add_argument("--input", required=True, help="Path to web.xml.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("web.xml not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_web_xml(path)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        if "ParseError" in type(exc).__name__ or isinstance(exc, ValueError):
            logger.error("Invalid XML: %s", exc)
            return EXIT_INPUT_ERROR
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
