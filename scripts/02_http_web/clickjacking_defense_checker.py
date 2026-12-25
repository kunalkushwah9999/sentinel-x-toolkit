#!/usr/bin/env python3
"""Compare `X-Frame-Options` and CSP `frame-ancestors` for clickjacking defense conflicts.

Checks:
- Missing both XFO and CSP `frame-ancestors`.
- Deprecated `X-Frame-Options: ALLOW-FROM ...` (unsupported in modern browsers).
- Invalid XFO values.
- Permissive `frame-ancestors *` or `http://` sources.
- Conflict between strict XFO (`DENY`) and permissive `frame-ancestors` (older vs
  modern browser inconsistency!).

Usage example:
    python3 scripts/02_http_web/clickjacking_defense_checker.py --input headers.json --format json

Limitations & false-positive notes:
- Intentionally embeddable widgets require explicit `frame-ancestors` origin allowlists.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "clickjacking_defense_checker"
TOOL_VERSION = "0.1.0"


def _extract_frame_ancestors(csp: str) -> list[str] | None:
    for chunk in csp.split(";"):
        parts = chunk.strip().split()
        if parts and parts[0].lower() == "frame-ancestors":
            return parts[1:]
    return None


def audit_clickjacking(headers: dict[str, str], target: str) -> ToolReport:
    started = utc_now_iso()
    norm = {k.strip().lower(): str(v).strip() for k, v in headers.items()}
    xfo = norm.get("x-frame-options", "").upper()
    csp = norm.get("content-security-policy", "")
    fa = _extract_frame_ancestors(csp) if csp else None
    findings: list[Finding] = []

    if not xfo and fa is None:
        findings.append(
            Finding("FRAME-NO-DEFENSE", "No clickjacking protection (missing XFO and CSP frame-ancestors)", "medium", "potential", target, "Page may be embedded inside arbitrary cross-origin iframes.", "Set `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`) and `X-Frame-Options: DENY`.", "CWE-1021", "high")
        )

    if xfo:
        if xfo.startswith("ALLOW-FROM"):
            findings.append(
                Finding("FRAME-XFO-ALLOW-FROM-DEPRECATED", "X-Frame-Options uses deprecated ALLOW-FROM", "medium", "verified", target, "Modern Chromium/Firefox/Safari browsers ignore `ALLOW-FROM`.", "Replace with CSP `frame-ancestors https://trusted.example`.", "CWE-1021", "high")
            )
        elif xfo not in {"DENY", "SAMEORIGIN"}:
            findings.append(
                Finding("FRAME-XFO-INVALID", f"Invalid X-Frame-Options value '{xfo}'", "medium", "verified", target, "Expected `DENY` or `SAMEORIGIN`.", "Fix header value and pair with CSP `frame-ancestors`.", "CWE-1021", "high")
            )

    if fa is not None:
        low_fa = [s.lower() for s in fa]
        if "*" in low_fa or "https:" in low_fa or "http:" in low_fa:
            findings.append(
                Finding("FRAME-FA-WILDCARD", f"CSP frame-ancestors permits broad framing: {fa}", "medium", "verified", target, "Wildcard or scheme-wide `frame-ancestors` defeats clickjacking protection.", "Restrict to `'none'`, `'self'`, or explicit trusted HTTPS origins.", "CWE-1021", "high")
            )
        if any(s.startswith("http://") for s in low_fa):
            findings.append(
                Finding("FRAME-FA-HTTP-ORIGIN", "CSP frame-ancestors trusts plaintext HTTP origin", "medium", "verified", target, f"Observed HTTP source(s) in `frame-ancestors {fa}`.", "Allow HTTPS origins only.", "CWE-319", "high")
            )
        if xfo == "DENY" and low_fa != ["'none'"]:
            findings.append(
                Finding("FRAME-HEADER-CONFLICT", "X-Frame-Options: DENY conflicts with CSP frame-ancestors", "low", "verified", target, f"XFO blocks all framing while `frame-ancestors` is {fa}.", "Align both policies consistently.", "CWE-16", "high")
            )
        elif xfo == "SAMEORIGIN" and any(s not in {"'self'", "'none'"} for s in low_fa):
            findings.append(
                Finding("FRAME-HEADER-CONFLICT", "X-Frame-Options: SAMEORIGIN conflicts with cross-origin CSP frame-ancestors", "info", "verified", target, f"Older clients honoring XFO block origins allowed by `frame-ancestors {fa}`.", "Drop `X-Frame-Options` if cross-origin framing is intentional.", "CWE-16", "high")
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"x_frame_options": xfo or None, "frame_ancestors": fa},
        limitations=["Does not inspect JavaScript frame-busting scripts (which are weaker than HTTP headers)."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check X-Frame-Options vs CSP frame-ancestors offline.")
    parser.add_argument("--input", required=True, help="JSON file of HTTP response headers.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Input JSON must be an object.")
        hdrs = raw.get("headers") if isinstance(raw.get("headers"), dict) else raw
        report = audit_clickjacking(hdrs, str(raw.get("url", path)))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
