#!/usr/bin/env python3
"""Static SMTP & transactional email header-injection auditor (CWE-93 / CWE-295).

Checks Python (`smtplib`/`send_mail`), Node (`nodemailer`), and PHP (`mail`/`PHPMailer`):
- User input interpolated into `To`, `From`, `Subject`, `Reply-To`, `Cc`, `Bcc` headers without CR/LF rejection
- `nodemailer` SMTP transport disabling TLS verification (`tls: { rejectUnauthorized: false }`)
- Raw HTML email bodies interpolating request params without escaping (phishing/HTML injection)

Usage example:
    python3 scripts/13_web_api_elite/email_header_injection_smtp_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; modern libraries reject some `\r\n` sequences internally.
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

TOOL_NAME = "email_header_injection_smtp_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb"}
CTX_RE = re.compile(r"(?:smtplib|nodemailer|send_mail|sendMail|PHPMailer|\bmail\s*\(|createTransport)", re.I)

HDR_USER_RE = re.compile(r"""(?:Subject|Reply-To|From|Cc|Bcc|replyTo|subject)\s*[:=]\s*[^\n]*(?:req\.(?:body|query)|request\.(?:args|form|json|POST|GET)|\$_(?:GET|POST|REQUEST))""", re.I)
SMTP_TLS_OFF_RE = re.compile(r"""rejectUnauthorized\s*:\s*false""", re.I)
HTML_INJ_RE = re.compile(r"""\bhtml\s*:\s*`[^`]*\$\{[^}]*(?:req\.|name|msg|comment|body)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if HDR_USER_RE.search(line):
            findings.append(Finding("EMAIL-HEADER-USER-INPUT", "Email header populated directly from request input (CRLF/injection review)", "medium", "potential", loc, "Unvalidated user input in email headers risks header/recipient injection (CWE-93).", "Reject CR/LF characters and validate email addresses strictly against RFC syntax.", "CWE-93", "medium"))
        if SMTP_TLS_OFF_RE.search(line):
            findings.append(Finding("SMTP-TLS-VERIFY-OFF", "SMTP transport disables TLS certificate verification", "high", "potential", loc, "Disabling TLS validation exposes SMTP credentials and email contents to MitM.", "Remove `rejectUnauthorized: false` and trust proper CA certificates.", "CWE-295", "high"))
        if HTML_INJ_RE.search(line):
            findings.append(Finding("EMAIL-HTML-BODY-INTERPOLATION", "HTML email body interpolates dynamic input without visible escaping", "medium", "potential", loc, "Injected HTML links inside branded emails enable high-trust phishing.", "Use auto-escaping email templates and sanitize rich inputs.", "CWE-79", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static SMTP/email source check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static SMTP and transactional email header-injection auditor.")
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
