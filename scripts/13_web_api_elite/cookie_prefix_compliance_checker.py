#!/usr/bin/env python3
"""Offline RFC 6265bis __Host- and __Secure- cookie-prefix compliance checker (redacted!).

Checks raw `Set-Cookie:` header lines (values discarded immediately!):
- `__Host-` cookies MUST have `Secure`, `Path=/`, and NO `Domain=` attribute
- `__Secure-` cookies MUST have `Secure`
- Session/auth cookie names missing `__Host-`/`__Secure-` prefix emit hardening advice

Usage example:
    python3 scripts/13_web_api_elite/cookie_prefix_compliance_checker.py --input cookies.txt --format json

Limitations & false-positive notes:
- RFC 6265bis prefixes apply to HTTPS origins; localhost development environments may differ.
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

TOOL_NAME = "cookie_prefix_compliance_checker"
TOOL_VERSION = "0.1.0"


def check_cookies(raw: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    count = 0
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("set-cookie:"):
            s = s.split(":", 1)[1].strip()
        parts = [p.strip() for p in s.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        count += 1
        name = parts[0].split("=", 1)[0].strip()
        secure = False
        path_val = None
        domain_val = None
        for attr in parts[1:]:
            if "=" in attr:
                k, v = attr.split("=", 1)
                kl = k.strip().lower()
                if kl == "path":
                    path_val = v.strip()
                elif kl == "domain":
                    domain_val = v.strip()
            elif attr.lower() == "secure":
                secure = True

        if name.startswith("__Host-"):
            if not secure:
                findings.append(Finding("COOKIE-HOST-NO-SECURE", f"__Host- cookie '{name}' missing Secure flag", "high", "verified", name, "Browsers reject `__Host-` cookies missing `Secure`.", "Add `Secure`.", "CWE-614", "high"))
            if path_val != "/":
                findings.append(Finding("COOKIE-HOST-BAD-PATH", f"__Host- cookie '{name}' must use Path=/ (got {path_val})", "high", "verified", name, "RFC 6265bis requires `Path=/` for `__Host-` prefix.", "Set `Path=/`.", "CWE-1275", "high"))
            if domain_val is not None:
                findings.append(Finding("COOKIE-HOST-HAS-DOMAIN", f"__Host- cookie '{name}' must NOT specify Domain", "high", "verified", name, "Specifying `Domain` violates host-only `__Host-` contract.", "Remove the `Domain` attribute.", "CWE-1275", "high"))
        elif name.startswith("__Secure-") and not secure:
            findings.append(Finding("COOKIE-SECURE-NO-SECURE", f"__Secure- cookie '{name}' missing Secure flag", "high", "verified", name, "Browsers reject `__Secure-` cookies missing `Secure`.", "Add `Secure`.", "CWE-614", "high"))
        elif any(k in name.lower() for k in ("session", "sid", "auth", "jwt")) and not name.startswith(("__Host-", "__Secure-")):
            findings.append(Finding("COOKIE-SESSION-NO-PREFIX", f"Auth/session cookie '{name}' lacks __Host-/__Secure- prefix", "low", "verified", name, "Hardening prefix protects against subdomain cookie tossing/overwrite.", "Adopt `__Host-` prefix for host-only HTTPS session cookies.", "CWE-1275", "medium"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-cookie-prefix", target, started, utc_now_iso(), findings, {"cookies_checked": count, "values_redacted": True}, ["Cookie values are discarded immediately."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check Set-Cookie headers for RFC 6265bis __Host-/__Secure- compliance.")
    parser.add_argument("--input", required=True, help="Text file with Set-Cookie lines.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = check_cookies(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
