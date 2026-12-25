#!/usr/bin/env python3
"""Check Strict-Transport-Security (HSTS) headers against browser preload eligibility.

Preload criteria checked (hstspreload.org):
- Valid `max-age` >= 31536000 seconds (1 year).
- `includeSubDomains` directive present.
- `preload` directive present.

Usage example:
    python3 scripts/02_http_web/hsts_preload_checker.py \
        --header "max-age=31536000; includeSubDomains; preload" --format json

Limitations & false-positive notes:
- Offline header evaluation cannot verify valid HTTPS serving across all
  subdomains or HTTP->HTTPS apex redirects (required before submitting).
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

TOOL_NAME = "hsts_preload_checker"
TOOL_VERSION = "0.1.0"
MIN_PRELOAD_MAX_AGE = 31_536_000


def parse_hsts(raw: str) -> dict[str, object]:
    text = raw.strip()
    if text.lower().startswith("strict-transport-security:"):
        text = text.split(":", 1)[1].strip()
    max_age: int | None = None
    include_subdomains = False
    preload = False
    invalid_tokens: list[str] = []

    for chunk in text.split(";"):
        tok = chunk.strip()
        if not tok:
            continue
        low = tok.lower()
        if low.startswith("max-age="):
            val = tok.split("=", 1)[1].strip().strip('"')
            try:
                max_age = int(val)
            except ValueError:
                max_age = -1
        elif low == "includesubdomains":
            include_subdomains = True
        elif low == "preload":
            preload = True
        else:
            invalid_tokens.append(tok)

    return {
        "max_age": max_age,
        "include_subdomains": include_subdomains,
        "preload": preload,
        "invalid_tokens": invalid_tokens,
    }


def evaluate_hsts(raw_header: str, target: str) -> ToolReport:
    started = utc_now_iso()
    parsed = parse_hsts(raw_header)
    findings: list[Finding] = []
    max_age = parsed["max_age"]

    if max_age is None or (isinstance(max_age, int) and max_age < 0):
        findings.append(
            Finding(
                rule_id="HSTS-INVALID-MAX-AGE",
                title="HSTS header missing or contains invalid max-age",
                severity="high",
                status="verified",
                target=target,
                description=f"Could not parse a valid non-negative integer max-age from {raw_header!r}.",
                remediation="Set `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
                cwe="CWE-319",
                confidence="high",
            )
        )
    elif isinstance(max_age, int) and max_age == 0:
        findings.append(
            Finding(
                rule_id="HSTS-DISABLED",
                title="HSTS max-age=0 effectively disables HSTS caching",
                severity="medium",
                status="verified",
                target=target,
                description="Setting `max-age=0` clears cached HSTS entries in browsers.",
                remediation="Set `max-age=31536000` once HTTPS is fully deployed.",
                cwe="CWE-319",
                confidence="high",
            )
        )
    elif isinstance(max_age, int) and max_age < MIN_PRELOAD_MAX_AGE:
        findings.append(
            Finding(
                rule_id="HSTS-SHORT-MAX-AGE",
                title=f"HSTS max-age ({max_age}s) is below preload requirement ({MIN_PRELOAD_MAX_AGE}s)",
                severity="low",
                status="verified",
                target=target,
                description="Preload eligibility requires at least 1 year (31536000 seconds).",
                remediation="Increase `max-age` to at least `31536000`.",
                cwe="CWE-319",
                confidence="high",
            )
        )

    if not parsed["include_subdomains"]:
        findings.append(
            Finding(
                rule_id="HSTS-MISSING-SUBDOMAINS",
                title="HSTS header lacks includeSubDomains",
                severity="low",
                status="verified",
                target=target,
                description="Subdomains are not protected by HSTS and preload eligibility requires `includeSubDomains`.",
                remediation="Confirm all subdomains support HTTPS, then add `includeSubDomains`.",
                cwe="CWE-319",
                confidence="high",
                false_positive_notes="Safe to omit until legacy HTTP-only subdomains are migrated.",
            )
        )

    if not parsed["preload"]:
        findings.append(
            Finding(
                rule_id="HSTS-MISSING-PRELOAD",
                title="HSTS header lacks preload directive",
                severity="info",
                status="verified",
                target=target,
                description="Without `preload`, first-time visitors rely on trust-on-first-use.",
                remediation="Add `preload` only after verifying permanent HTTPS support across every subdomain.",
                cwe="CWE-319",
                confidence="high",
            )
        )

    if parsed["invalid_tokens"]:
        findings.append(
            Finding(
                rule_id="HSTS-UNKNOWN-DIRECTIVE",
                title="Unknown HSTS directive token(s) present",
                severity="info",
                status="verified",
                target=target,
                description=f"Unrecognized directive(s): {parsed['invalid_tokens']}.",
                remediation="Remove malformed or deprecated HSTS tokens.",
                cwe="CWE-16",
                confidence="high",
            )
        )

    eligible = (
        isinstance(max_age, int)
        and max_age >= MIN_PRELOAD_MAX_AGE
        and bool(parsed["include_subdomains"])
        and bool(parsed["preload"])
    )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"parsed": parsed, "preload_eligible_header": eligible},
        limitations=[
            "Checks header syntax only; verify live HTTPS redirects and subdomain coverage separately before submitting to preload lists.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check HSTS header preload eligibility offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--header", help="Inline HSTS header value.")
    group.add_argument("--input", help="File containing HSTS header line.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            raw = path.read_text(encoding="utf-8").strip()
            target = str(path)
        else:
            raw = args.header
            target = "inline-hsts"
        report = evaluate_hsts(raw, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
