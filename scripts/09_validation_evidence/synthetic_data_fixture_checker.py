#!/usr/bin/env python3
"""Verify test-evidence fixtures contain no real-looking PII or live credential material.

Checks files/directories for:
- Real-looking cloud/API tokens (`AKIA...`, `ghp_...`, `sk_live_...`, `AIza...`, Slack `xoxb-`)
- PEM private keys and live-looking JWTs
- US SSN patterns and Luhn-valid payment card numbers
- Non-RFC-2606 email domains (flags emails outside `.example`, `.test`, `example.com/org/net`, `localhost`)
- STRICTLY redacts every matched value (never echoed in output!)

Usage example:
    python3 scripts/09_validation_evidence/synthetic_data_fixture_checker.py \
        --input ./fixtures --format json --fail-on-findings

Limitations & false-positive notes:
- Deliberate fake tokens matching real vendor prefixes (e.g., Stripe `sk_live_` test regexes) will
  still trigger; use clearly synthetic placeholder strings in fixtures.
"""

from __future__ import annotations

import argparse
import hashlib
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

TOOL_NAME = "synthetic_data_fixture_checker"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("FIXTURE-AWS-KEY", "critical", "CWE-798", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS-format key ID found in fixture (redacted)"),
    ("FIXTURE-GITHUB-TOKEN", "critical", "CWE-798", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub-format token found in fixture (redacted)"),
    ("FIXTURE-STRIPE-LIVE-KEY", "critical", "CWE-798", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "Stripe live-format secret key found in fixture (redacted)"),
    ("FIXTURE-SLACK-TOKEN", "critical", "CWE-798", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"), "Slack-format token found in fixture (redacted)"),
    ("FIXTURE-PRIVATE-KEY", "critical", "CWE-321", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "PEM private key header found in fixture (redacted)"),
    ("FIXTURE-JWT", "high", "CWE-200", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT-format token found in fixture (redacted)"),
    ("FIXTURE-SSN", "high", "CWE-359", re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "SSN-format string found in fixture (redacted)"),
]
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "example.test", "invalid", "localhost")


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    tot = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return tot % 10 == 0


def _is_safe_email_domain(dom: str) -> bool:
    dl = dom.lower()
    return dl in SAFE_EMAIL_DOMAINS or dl.endswith((".example", ".test", ".invalid", ".local"))


def _fp(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8", errors="ignore")).hexdigest()[:10]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, sev, cwe, pat, title in PATTERNS:
        m = pat.search(content)
        if m:
            findings.append(Finding(rule_id, title, sev, "potential", rel, "Fixture appears to include non-synthetic credential/PII material (redacted).", "Replace with synthetic clearly-fake placeholder values and rotate if real.", cwe, "high", evidence={"sha256_prefix": _fp(m.group(0)), "value_redacted": True}))

    non_synth_emails = 0
    for m in EMAIL_RE.finditer(content):
        if not _is_safe_email_domain(m.group(1)):
            non_synth_emails += 1
    if non_synth_emails:
        findings.append(Finding("FIXTURE-REAL-EMAIL-DOMAIN", f"{non_synth_emails} email(s) use non-RFC-2606 domain(s) (redacted)", "medium", "potential", rel, "Test fixtures should use reserved domains (`example.com`, `*.test`, `*.example`) to avoid storing real user PII.", "Replace with synthetic RFC 2606 email addresses.", "CWE-359", "medium", evidence={"count": non_synth_emails, "value_redacted": True}))

    for m in CARD_RE.finditer(content):
        digits = re.sub(r"\D", "", m.group(0))
        if _luhn_ok(digits):
            findings.append(Finding("FIXTURE-LUHN-CARD", "Luhn-valid card-format number found in fixture (redacted)", "high", "potential", rel, "Ensure test fixtures do not embed real payment card numbers.", "Use clearly non-real placeholder numbers documented as test vectors.", "CWE-359", "medium", evidence={"digits": len(digits), "sha256_prefix": _fp(digits), "value_redacted": True}))
            break
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file()
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            if fpath.stat().st_size > 2_000_000:
                continue
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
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
        metadata={"files_scanned": len(files), "values_redacted": True},
        limitations=["Pattern-based detection cannot distinguish intentional synthetic vendor-prefix test vectors from live keys."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify fixtures contain no real-looking PII or live secrets.")
    parser.add_argument("--input", required=True, help="Fixture file or directory.")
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
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
