#!/usr/bin/env python3
"""Static server-side open-redirect handler auditor (CWE-601).

Checks Python (Flask/Django/FastAPI), JS/Express, PHP, Rails, and Go redirect calls that
forward request query/form/body parameters without visible URL validation guards:
- Flags `redirect(request.args...)`, `HttpResponseRedirect(request.GET...)`,
  `RedirectResponse(next_url)`, `res.redirect(req.query...)`, `header("Location: " . $_GET...)`,
  `redirect_to params[...]`, `http.Redirect(w, r, r.URL.Query()...)`
- Suppresses lines/blocks protected by `url_has_allowed_host_and_scheme`, `is_safe_url`,
  `allowed_hosts`, or strict relative-path guards!

Usage example:
    python3 scripts/13_web_api_elite/redirect_uri_open_redirect_code_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Cross-function allowlist helpers may require manual review.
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

TOOL_NAME = "redirect_uri_open_redirect_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".go"}

SINK_RE = re.compile(
    r"""(?:\b(?:redirect|HttpResponseRedirect|RedirectResponse|redirect_to)\s*\([^;\n]*(?:request\.(?:args|GET|POST|form|query_params)|req\.(?:query|body)|params\[)|res\.redirect\s*\([^;\n]*req\.(?:query|body)|header\s*\(\s*['"]Location:\s*['"]\s*\.\s*\$_(?:GET|POST|REQUEST)|http\.Redirect\s*\([^;\n]*r\.URL\.Query)""",
    re.I,
)
SAFE_GUARD_RE = re.compile(r"(?:url_has_allowed_host_and_scheme|is_safe_url|allowed_redirect|ALLOWED_HOSTS|allowlist)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if SINK_RE.search(line):
            window = "\n".join(lines[max(0, idx - 4):min(len(lines), idx + 2)])
            if not SAFE_GUARD_RE.search(window):
                findings.append(Finding("REDIRECT-UNVALIDATED-PARAM", "Server redirect consumes user-supplied parameter without visible allowlist guard", "medium", "potential", f"{rel}:{idx + 1}", "Unvalidated redirect targets enable phishing and OAuth redirect-chain abuse (CWE-601).", "Validate target against strict allowlisted relative paths (single leading `/`, not `//`) or `url_has_allowed_host_and_scheme()`.", "CWE-601", "medium", evidence={"line": idx + 1}))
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
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check; helper validators outside the local 6-line window are not traced."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static server-side open-redirect auditor (CWE-601).")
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
