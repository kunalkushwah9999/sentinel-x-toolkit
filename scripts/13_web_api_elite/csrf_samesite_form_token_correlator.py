#!/usr/bin/env python3
"""Offline correlator for HTML POST forms missing CSRF tokens vs cookie SameSite policy (CWE-352).

Checks HTML/template directories alongside optional captured `Set-Cookie` headers:
- Flags `<form ... method="post">` blocks lacking hidden CSRF token inputs (`csrf`, `_token`,
  `authenticity_token`, `xsrf`)
- Escalates severity to HIGH when paired with cookies missing `SameSite` or using `SameSite=None`!

Usage example:
    python3 scripts/13_web_api_elite/csrf_samesite_form_token_correlator.py \
        --input ./templates --cookies set_cookie.txt --format json

Limitations & false-positive notes:
- JS `fetch()` forms adding custom `X-CSRF-Token` headers dynamically may appear tokenless in raw HTML.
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

TOOL_NAME = "csrf_samesite_form_token_correlator"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".html", ".htm", ".j2", ".jinja", ".erb", ".php", ".ejs"}
FORM_RE = re.compile(r"<form\b[^>]*method\s*=\s*['\"]?post['\"]?[^>]*>(.*?)</form>", re.I | re.S)
CSRF_FIELD_RE = re.compile(r"(?:csrf|xsrf|authenticity_token|_token|csrfmiddlewaretoken)", re.I)


def _weak_samesite(cookie_text: str | None) -> bool:
    if not cookie_text:
        return False
    low = cookie_text.lower()
    return ("samesite=none" in low) or ("samesite=" not in low)


def audit_forms(target_path: Path, cookie_text: str | None) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    weak_ss = _weak_samesite(cookie_text)
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            for idx, m in enumerate(FORM_RE.finditer(txt), 1):
                if not CSRF_FIELD_RE.search(m.group(1)):
                    sev = "high" if weak_ss else "medium"
                    findings.append(Finding("CSRF-FORM-NO-TOKEN", f"POST form #{idx} lacks hidden CSRF token input", sev, "potential", f"{rel}:form#{idx}", "State-changing form omits anti-CSRF token" + (" AND cookie SameSite is missing/None." if weak_ss else "."), "Embed synchronizer CSRF tokens on all POST forms and set `SameSite=Lax`/`Strict`.", "CWE-352", "high" if weak_ss else "medium", evidence={"weak_samesite_cookie": weak_ss}))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-csrf-correlator", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files), "weak_samesite_cookie": weak_ss}, ["Raw cookie values are never printed."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Correlate HTML POST forms missing CSRF tokens with SameSite cookie settings.")
    parser.add_argument("--input", required=True, help="HTML/template file or directory.")
    parser.add_argument("--cookies", help="Optional text file containing Set-Cookie headers.")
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
        ct = Path(args.cookies).read_text(encoding="utf-8") if args.cookies else None
        report = audit_forms(target, ct)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
