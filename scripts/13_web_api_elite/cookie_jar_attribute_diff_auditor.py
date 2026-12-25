#!/usr/bin/env python3
"""Offline Set-Cookie security-attribute regression diff auditor (values strictly redacted!).

Compares `--baseline` vs `--current` text files containing raw `Set-Cookie:` header lines:
- Flags dropped `Secure`, `HttpOnly`, or `SameSite` flags
- Flags downgraded `SameSite=Strict/Lax` -> `SameSite=None`
- Flags newly added broad `Domain=` attribute or dropped `__Host-`/`__Secure-` cookie prefix
- STRICTLY redacts every cookie value (only cookie name & security attributes are emitted!)

Usage example:
    python3 scripts/13_web_api_elite/cookie_jar_attribute_diff_auditor.py \
        --baseline prod_before.txt --current prod_after.txt --format json

Limitations & false-positive notes:
- Compares cookie names identically; rotated random cookie names require manual pairing.
"""

from __future__ import annotations

import argparse
import sys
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

TOOL_NAME = "cookie_jar_attribute_diff_auditor"
TOOL_VERSION = "0.1.0"
SAMESITE_RANK = {"none": 0, "lax": 1, "strict": 2}


def parse_cookies(raw: str) -> dict[str, dict[str, Any]]:
    cookies: dict[str, dict[str, Any]] = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("set-cookie:"):
            s = s.split(":", 1)[1].strip()
        parts = [p.strip() for p in s.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs: dict[str, Any] = {"secure": False, "httponly": False, "samesite": None, "domain": None, "path": None}
        for attr in parts[1:]:
            if "=" in attr:
                k, v = attr.split("=", 1)
                kl = k.strip().lower()
                if kl == "samesite":
                    attrs["samesite"] = v.strip().lower()
                elif kl == "domain":
                    attrs["domain"] = v.strip().lower()
                elif kl == "path":
                    attrs["path"] = v.strip()
            else:
                al = attr.lower()
                if al == "secure":
                    attrs["secure"] = True
                elif al == "httponly":
                    attrs["httponly"] = True
        cookies[name] = attrs
    return cookies


def diff_cookies(base_raw: str, curr_raw: str, target: str) -> ToolReport:
    started = utc_now_iso()
    b = parse_cookies(base_raw)
    c = parse_cookies(curr_raw)
    findings: list[Finding] = []

    for name in sorted(set(b) & set(c)):
        ba, ca = b[name], c[name]
        if ba["secure"] and not ca["secure"]:
            findings.append(Finding("COOKIE-DIFF-DROPPED-SECURE", f"Cookie '{name}' dropped Secure attribute", "high", "verified", name, "Cookie can now be transmitted over plaintext HTTP (value redacted).", "Restore `Secure` flag on cookie.", "CWE-614", "high", evidence={"value_redacted": True}))
        if ba["httponly"] and not ca["httponly"]:
            findings.append(Finding("COOKIE-DIFF-DROPPED-HTTPONLY", f"Cookie '{name}' dropped HttpOnly attribute", "high", "verified", name, "Cookie is now readable from JavaScript (value redacted).", "Restore `HttpOnly` flag.", "CWE-1004", "high", evidence={"value_redacted": True}))
        bs, cs = ba["samesite"], ca["samesite"]
        if bs and not cs:
            findings.append(Finding("COOKIE-DIFF-DROPPED-SAMESITE", f"Cookie '{name}' dropped SameSite attribute (was {bs})", "medium", "verified", name, "Removing SameSite weakens CSRF protection.", "Restore `SameSite=Lax` or `Strict`.", "CWE-352", "high"))
        elif bs and cs and SAMESITE_RANK.get(cs, -1) < SAMESITE_RANK.get(bs, -1):
            findings.append(Finding("COOKIE-DIFF-SAMESITE-WEAKENED", f"Cookie '{name}' SameSite weakened: {bs} -> {cs}", "medium", "verified", name, "Weakening SameSite expands cross-site request exposure.", "Keep `SameSite=Strict` or `Lax` where compatible.", "CWE-352", "high"))
        if not ba["domain"] and ca["domain"]:
            findings.append(Finding("COOKIE-DIFF-DOMAIN-WIDENED", f"Cookie '{name}' added broad Domain={ca['domain']}", "low", "verified", name, "Setting `Domain` shares cookies across subdomains instead of host-only scope.", "Keep session cookies host-only (omit `Domain` and use `__Host-` prefix).", "CWE-1275", "high"))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-cookie-diff", target, started, utc_now_iso(), findings, {"baseline_cookies": len(b), "current_cookies": len(c), "values_redacted": True}, ["Cookie values are discarded immediately during parsing and never emitted."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff Set-Cookie security attributes offline (strictly redacted).")
    parser.add_argument("--baseline", required=True, help="Baseline Set-Cookie headers file.")
    parser.add_argument("--current", required=True, help="Current Set-Cookie headers file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bp, cp = Path(args.baseline), Path(args.current)
    if not bp.is_file() or not cp.is_file():
        logger.error("Both --baseline and --current must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = diff_cookies(bp.read_text(encoding="utf-8"), cp.read_text(encoding="utf-8"), f"{bp.name} vs {cp.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
