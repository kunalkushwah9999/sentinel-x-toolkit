#!/usr/bin/env python3
"""Evaluate `Referrer-Policy` header values (including comma-separated fallback chains).

Usage example:
    python3 scripts/02_http_web/referrer_policy_auditor.py \
        --header "unsafe-url" --format json

Limitations & false-positive notes:
- Evaluates header syntax per W3C Referrer Policy specification (last valid token wins).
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

TOOL_NAME = "referrer_policy_auditor"
TOOL_VERSION = "0.1.0"

POLICY_GRADES = {
    "no-referrer": ("strong", None),
    "same-origin": ("strong", None),
    "strict-origin": ("strong", None),
    "strict-origin-when-cross-origin": ("strong", None),
    "origin": ("weak", "Leaks origin even across HTTPS->HTTP downgrades."),
    "origin-when-cross-origin": ("weak", "Sends full path/query on same-origin and origin on HTTPS->HTTP downgrades."),
    "no-referrer-when-downgrade": ("weak", "Sends full path/query (potentially sensitive tokens/IDs) to cross-origin HTTPS sites."),
    "unsafe-url": ("high", "Always sends full URL including path and query string to every origin, even HTTP."),
}


def audit_referrer_policy(raw: str, target: str) -> ToolReport:
    started = utc_now_iso()
    val = raw.strip()
    if val.lower().startswith("referrer-policy:"):
        val = val.split(":", 1)[1].strip()
    tokens = [t.strip().lower() for t in val.split(",") if t.strip()]
    findings: list[Finding] = []

    if not tokens:
        findings.append(
            Finding(
                rule_id="REFPOL-MISSING",
                title="Empty or missing Referrer-Policy header",
                severity="low",
                status="verified",
                target=target,
                description="Specify an explicit policy rather than relying on browser defaults.",
                remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
                cwe="CWE-200",
                confidence="high",
            )
        )
        effective = None
    else:
        invalid = [t for t in tokens if t not in POLICY_GRADES]
        valid = [t for t in tokens if t in POLICY_GRADES]
        for inv in invalid:
            findings.append(
                Finding(
                    rule_id="REFPOL-INVALID-TOKEN",
                    title=f"Invalid Referrer-Policy token '{inv}'",
                    severity="low",
                    status="verified",
                    target=target,
                    description="Browsers ignore unrecognized tokens and fall back to earlier tokens or defaults.",
                    remediation="Use standard W3C Referrer Policy tokens.",
                    cwe="CWE-16",
                    confidence="high",
                )
            )
        # Per W3C spec, the last recognized token wins.
        effective = valid[-1] if valid else None
        if effective is None:
            findings.append(
                Finding(
                    rule_id="REFPOL-NO-VALID-TOKEN",
                    title="No valid token in Referrer-Policy header",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Header `{val}` contains zero recognized Referrer-Policy tokens.",
                    remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
                    cwe="CWE-200",
                    confidence="high",
                )
            )
        else:
            grade, reason = POLICY_GRADES[effective]
            if grade == "high":
                findings.append(
                    Finding(
                        rule_id="REFPOL-UNSAFE-URL",
                        title="Referrer-Policy uses 'unsafe-url' (full URL leakage)",
                        severity="medium",
                        status="verified",
                        target=target,
                        description=str(reason),
                        remediation="Replace with `strict-origin-when-cross-origin` or `no-referrer`.",
                        cwe="CWE-200",
                        confidence="high",
                    )
                )
            elif grade == "weak":
                findings.append(
                    Finding(
                        rule_id="REFPOL-WEAK-POLICY",
                        title=f"Referrer-Policy '{effective}' is weaker than recommended",
                        severity="low",
                        status="verified",
                        target=target,
                        description=str(reason),
                        remediation="Upgrade to `strict-origin-when-cross-origin`, `same-origin`, or `no-referrer`.",
                        cwe="CWE-200",
                        confidence="high",
                    )
                )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"tokens": tokens, "effective_policy": effective},
        limitations=["Per-element `referrerpolicy` attributes and `<meta name='referrer'>` may override HTTP headers."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Referrer-Policy header values offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--header", help="Inline Referrer-Policy header value.")
    group.add_argument("--input", help="File containing Referrer-Policy header value.")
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
            target = "inline-header"
        report = audit_referrer_policy(raw, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
