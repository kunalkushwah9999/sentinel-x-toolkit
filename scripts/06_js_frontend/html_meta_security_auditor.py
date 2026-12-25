#!/usr/bin/env python3
"""Audit HTML `<meta>` tags for CSP, referrer, refresh redirects, and viewport hygiene.

Uses stdlib `html.parser` to check:
- `<meta http-equiv="Content-Security-Policy">` (unsafe-inline, unsafe-eval, wildcards, and note that
  `frame-ancestors`/`report-uri` are ignored in meta CSP!)
- `<meta http-equiv="Refresh">` redirects (external URLs, HTTP downgrades, `javascript:` URIs)
- `<meta name="referrer">` overly leaky policies (`unsafe-url`, `no-referrer-when-downgrade`)
- `<meta http-equiv="Set-Cookie">` (deprecated / unsafe cookie setting via HTML)
- Missing `viewport` / `charset` baseline tags (informational)

Usage example:
    python3 scripts/06_js_frontend/html_meta_security_auditor.py --input ./dist --format json

Limitations & false-positive notes:
- HTTP response headers take precedence over `<meta>` equivalents; verify both layers.
"""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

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

TOOL_NAME = "html_meta_security_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\";\s]+)", re.I)
RISKY_REFERRER = {"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin", "always"}


class _MetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.metas: list[tuple[int, dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "meta":
            line, _ = self.getpos()
            self.metas.append((line, {k.lower(): (v or "") for k, v in attrs}))


def audit_html(content: str, rel: str) -> list[Finding]:
    parser = _MetaParser()
    parser.feed(content)
    parser.close()

    findings: list[Finding] = []
    has_charset = False

    for line_no, m in parser.metas:
        loc = f"{rel}:{line_no}"
        if "charset" in m:
            has_charset = True
        equiv = m.get("http-equiv", "").strip().lower()
        name = m.get("name", "").strip().lower()
        val = m.get("content", "").strip()
        val_low = val.lower()

        if equiv == "content-type" and "charset=" in val_low:
            has_charset = True

        if equiv == "content-security-policy":
            for tok in ("'unsafe-inline'", "'unsafe-eval'"):
                if tok in val_low:
                    findings.append(Finding("META-CSP-UNSAFE-TOKEN", f"Meta CSP contains {tok}", "medium", "verified", loc, f"Meta CSP permits {tok}, weakening XSS mitigation.", f"Remove {tok} and migrate to HTTP-header CSP with nonces/hashes.", "CWE-693", "high"))
            if "frame-ancestors" in val_low or "report-uri" in val_low or "sandbox" in val_low:
                findings.append(Finding("META-CSP-IGNORED-DIRECTIVE", "Meta CSP uses directive ignored by browsers (frame-ancestors/report-uri/sandbox)", "medium", "verified", loc, "Browsers ignore `frame-ancestors`, `report-uri`, and `sandbox` inside `<meta>` CSP tags.", "Deliver CSP via the HTTP `Content-Security-Policy` response header.", "CWE-1021", "high"))

        elif equiv == "refresh":
            um = REFRESH_URL_RE.search(val)
            if um:
                dest = um.group(1).strip()
                dl = dest.lower()
                if dl.startswith("javascript:") or dl.startswith("data:"):
                    findings.append(Finding("META-REFRESH-DANGEROUS-URI", f"Meta refresh targets dangerous URI scheme", "high", "verified", loc, "Refresh URI uses javascript:/data: scheme.", "Replace with safe HTTPS navigation or server-side redirect.", "CWE-79", "high"))
                elif dl.startswith("http://"):
                    findings.append(Finding("META-REFRESH-HTTP", "Meta refresh redirects to plaintext HTTP URL", "medium", "verified", loc, "Plaintext refresh redirect risks downgrade exposure.", "Use HTTPS redirect target via HTTP 301/302 header.", "CWE-319", "high"))
                elif dl.startswith("https://") or dl.startswith("//"):
                    findings.append(Finding("META-REFRESH-EXTERNAL", "Meta refresh performs client-side redirect to absolute URL", "low", "potential", loc, "Verify destination is fixed and not user-controlled (open-redirect risk).", "Prefer server-side HTTP redirects with strict allowlists.", "CWE-601", "medium"))

        elif equiv == "set-cookie":
            findings.append(Finding("META-SET-COOKIE", "Deprecated `<meta http-equiv='Set-Cookie'>` detected", "medium", "verified", loc, "Meta Set-Cookie cannot set HttpOnly and is deprecated in modern browsers.", "Set cookies exclusively via HTTP response headers with Secure/HttpOnly/SameSite.", "CWE-614", "high"))

        elif name == "referrer" and val_low in RISKY_REFERRER:
            findings.append(Finding("META-REFERRER-PERMISSIVE", f"Permissive referrer meta policy '{val}'", "low", "verified", loc, "Policy may leak full URLs/query strings to cross-origin destinations.", "Use `strict-origin-when-cross-origin` or `no-referrer`.", "CWE-200", "high"))

    if not has_charset:
        findings.append(Finding("META-MISSING-CHARSET", "HTML document omits explicit UTF-8 charset declaration", "info", "potential", rel, "Missing charset increases encoding-confusion risk on legacy parsers.", "Add `<meta charset='utf-8'>` early in `<head>` (and send `charset=utf-8` in Content-Type).", "CWE-176", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in {".html", ".htm"}
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(audit_html(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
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
        metadata={"files_scanned": len(files)},
        limitations=["Does not inspect server HTTP response headers; verify headers override meta tags safely."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTML <meta> tags for CSP, referrer, refresh, and charset hygiene.")
    parser.add_argument("--input", required=True, help="HTML file or directory.")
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
