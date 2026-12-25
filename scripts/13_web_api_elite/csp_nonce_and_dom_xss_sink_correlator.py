#!/usr/bin/env python3
"""Correlate weak CSP policies with framework raw-HTML XSS sinks (CWE-79 / CWE-693).

Reads a project directory (`--input`) and an optional CSP policy string or header file (`--csp`):
- Inventories unescaped template/framework HTML sinks: React `dangerouslySetInnerHTML`,
  Vue `v-html`, Angular `[innerHTML]`/`bypassSecurityTrustHtml`, Jinja/Django `|safe`,
  Handlebars triple-stache `{{{`, EJS `<%-`
- Parses CSP `script-src` / `default-src` for `'unsafe-inline'`, `'unsafe-eval'`, `*`,
  `data:`, missing `object-src 'none'`, or missing nonces/hashes
- Escalates correlated risk when BOTH weak `script-src` AND raw-HTML sinks co-occur!

Usage example:
    python3 scripts/13_web_api_elite/csp_nonce_and_dom_xss_sink_correlator.py \
        --input ./web --csp "default-src 'self'; script-src 'self' 'unsafe-inline'" --format json

Limitations & false-positive notes:
- Presence of a raw-HTML sink does not prove XSS; verify sanitization (e.g., DOMPurify/nh3)
  on every data flow.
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

TOOL_NAME = "csp_nonce_and_dom_xss_sink_correlator"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".next"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".vue", ".html", ".htm", ".jinja", ".j2", ".ejs", ".hbs"}

SINKS: list[tuple[str, re.Pattern[str]]] = [
    ("react_dangerously_set_html", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("vue_v_html", re.compile(r"\bv-html\s*=")),
    ("angular_bypass_trust", re.compile(r"(?:\[innerHTML\]|bypassSecurityTrustHtml)")),
    ("jinja_django_safe_filter", re.compile(r"\|\s*safe\b")),
    ("handlebars_triple_stache", re.compile(r"\{\{\{")),
    ("ejs_unescaped_output", re.compile(r"<%-")),
]


def _analyze_csp(policy: str) -> list[str]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        toks = part.strip().split()
        if toks:
            directives[toks[0].lower()] = [t.lower() for t in toks[1:]]
    eff_script = directives.get("script-src") or directives.get("default-src") or []
    issues: list[str] = []
    if not eff_script:
        issues.append("missing_script_src_and_default_src")
    if "'unsafe-inline'" in eff_script and not any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in eff_script):
        issues.append("script_unsafe_inline_without_nonce")
    if "'unsafe-eval'" in eff_script:
        issues.append("script_unsafe_eval")
    if "*" in eff_script or "https:" in eff_script or "http:" in eff_script:
        issues.append("script_broad_wildcard_or_scheme")
    if "data:" in eff_script:
        issues.append("script_allows_data_uri")
    if "object-src" not in directives:
        issues.append("missing_object_src_none")
    return issues


def audit_correlate(target_path: Path, csp_policy: str | None) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    sink_hits: list[dict[str, object]] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            for idx, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                for sname, pat in SINKS:
                    if pat.search(line):
                        sink_hits.append({"sink": sname, "location": f"{rel}:{idx}"})
        except OSError as exc:
            errors.append(f"{fp}: {exc}")

    csp_issues = _analyze_csp(csp_policy) if csp_policy else []
    findings: list[Finding] = []
    weak_script = any(i.startswith("script_") or i.startswith("missing_script") for i in csp_issues)

    for issue in csp_issues:
        findings.append(Finding("CSP-DEFENSE-GAP", f"CSP policy weakness: {issue}", "medium" if weak_script else "low", "verified", "CSP", f"Content-Security-Policy weakness `{issue}` weakens XSS blast-radius containment.", "Use strict nonce-based CSP (`script-src 'nonce-...' 'strict-dynamic'`, `object-src 'none'`).", "CWE-693", "high"))

    if sink_hits and weak_script:
        findings.append(Finding("CSP-XSS-CORRELATED-RISK", f"{len(sink_hits)} raw-HTML sink(s) co-occur with weakened CSP script-src", "high", "potential", str(target_path), "Weakened `script-src` removes defense-in-depth if any unescaped HTML sink processes untrusted data (CWE-79).", "Eliminate raw-HTML sinks or enforce DOMPurify/strict sanitization AND deploy nonce-based CSP.", "CWE-79", "medium", evidence={"sink_count": len(sink_hits), "sample_locations": [s["location"] for s in sink_hits[:10]]}))
    elif sink_hits:
        findings.append(Finding("DOM-RAW-HTML-SINKS", f"{len(sink_hits)} raw-HTML template/framework sink(s) require sanitization review", "medium", "potential", str(target_path), "Unescaped sinks require manual taint/sanitization review.", "Prefer auto-escaped rendering or sanitize strictly with DOMPurify/nh3.", "CWE-79", "low", evidence={"sink_count": len(sink_hits), "sample_locations": [s["location"] for s in sink_hits[:10]]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static-correlator",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "sink_hits": len(sink_hits), "csp_issues": csp_issues},
        limitations=["Correlates CSP weaknesses with raw-HTML sinks; does not prove exploitability or trace sanitizer calls."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Correlate CSP weaknesses with raw-HTML XSS sinks offline.")
    parser.add_argument("--input", required=True, help="Frontend/template file or directory.")
    parser.add_argument("--csp", help="CSP header value string.")
    parser.add_argument("--csp-file", help="Path to text file containing CSP policy string.")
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
        policy = args.csp
        if args.csp_file:
            pf = Path(args.csp_file)
            if not pf.is_file():
                logger.error("CSP file not found: %s", pf)
                return EXIT_INPUT_ERROR
            policy = pf.read_text(encoding="utf-8").strip()
        report = audit_correlate(target, policy)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
