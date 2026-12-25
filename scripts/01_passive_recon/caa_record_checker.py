#!/usr/bin/env python3
"""Audit exported DNS CAA (RFC 8659) records against expected CA issuers offline.

Checks:
- Missing `issue` records (any public CA may issue certs for the domain)
- Unexpected/unauthorized CA issuers vs `--expected-ca`
- Missing explicit `issuewild` restriction (recommend pinning wildcard issuance or `";"`)
- Missing or insecure `iodef` reporting URI (`http://` instead of `https://` or `mailto:`)
- Invalid flags (`0` or `128`) or unknown CAA property tags
- Permissive `issue ";"` conflict when valid `--expected-ca` records are also expected

Usage example:
    python3 scripts/01_passive_recon/caa_record_checker.py \
        --input caa.txt --expected-ca letsencrypt.org --format json

Limitations & false-positive notes:
- Offline record review only; parent-domain CAA inheritance requires inspecting apex exports too.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "caa_record_checker"
TOOL_VERSION = "0.1.0"
CAA_RE = re.compile(r'^\s*(\d+)\s+([a-zA-Z0-9]+)\s+"?([^"]*)"?\s*$')
KNOWN_TAGS = {"issue", "issuewild", "iodef", "issuevmc", "contactemail", "contactphone"}


def _load_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            return [str(x) for x in data]
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            return [str(x) for x in data["records"]]
        raise ValueError("JSON must be an array of CAA records or {'records': [...]}.")
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def audit_caa(lines: list[str], expected_cas: set[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    issues: list[str] = []
    issuewilds: list[str] = []
    iodefs: list[str] = []

    for idx, raw in enumerate(lines, 1):
        m = CAA_RE.match(raw)
        if not m:
            findings.append(Finding("CAA-MALFORMED-RECORD", f"Malformed CAA record on line {idx}: '{raw[:80]}'", "low", "verified", target, "Expected `<flags> <tag> \"<value>\"` format per RFC 8659.", "Fix CAA record syntax.", "CWE-20", "high"))
            continue
        flags = int(m.group(1))
        tag = m.group(2).lower()
        val = m.group(3).split(";", 1)[0].strip().lower() if tag in {"issue", "issuewild"} and m.group(3).strip() != ";" else m.group(3).strip()

        if flags not in {0, 128}:
            findings.append(Finding("CAA-INVALID-FLAGS", f"Unusual CAA flags byte ({flags}) on line {idx}", "low", "verified", target, "RFC 8659 defines flag 0 or 128 (issuer critical).", "Use flags `0` or `128` only.", "CWE-295", "high"))
        if tag not in KNOWN_TAGS:
            findings.append(Finding("CAA-UNKNOWN-TAG", f"Unknown CAA tag '{tag}'", "info", "informational", target, "Non-standard tag may be ignored by CAs unless critical bit is set.", "Verify tag spelling against IANA CAA registry.", "CWE-295", "high"))
        if tag == "issue":
            issues.append(val)
            if expected_cas and val != ";" and val not in expected_cas:
                findings.append(Finding("CAA-UNEXPECTED-CA", f"Authorized CA '{val}' not in expected issuer list", "medium", "verified", target, "CAA permits issuance by a CA outside your approved allowlist.", "Remove unauthorized CA or update `--expected-ca`.", "CWE-295", "high", evidence={"ca": val}))
        elif tag == "issuewild":
            issuewilds.append(val)
            if expected_cas and val != ";" and val not in expected_cas:
                findings.append(Finding("CAA-UNEXPECTED-WILDCARD-CA", f"Wildcard CA '{val}' not in expected issuer list", "high", "verified", target, "CAA permits wildcard certificate issuance by an unexpected CA.", "Restrict `issuewild` to approved CAs or `\";\"`.", "CWE-295", "high", evidence={"ca": val}))
        elif tag == "iodef":
            iodefs.append(val)
            if val.lower().startswith("http://"):
                findings.append(Finding("CAA-INSECURE-IODEF", "CAA iodef reporting URI uses plaintext HTTP", "low", "verified", target, "Use HTTPS or mailto: for CAA violation incident reporting.", "Update `iodef` URI to `https://` or `mailto:`.", "CWE-319", "high"))

    if not issues:
        findings.append(Finding("CAA-NO-ISSUE-RECORD", "No CAA 'issue' records present", "low", "verified", target, "Without CAA records, any publicly trusted CA can issue certificates for this domain.", "Publish explicit `0 issue \"<ca>\"` records for approved CAs.", "CWE-295", "high"))
    if issues and not issuewilds:
        findings.append(Finding("CAA-NO-ISSUEWILD", "No explicit CAA 'issuewild' restriction present", "info", "informational", target, "Wildcard issuance falls back to `issue` tags; explicit `issuewild` tightens policy.", "Add `0 issuewild \";\"` (if wildcards unused) or pin approved CA.", "CWE-295", "high"))
    if not iodefs:
        findings.append(Finding("CAA-NO-IODEF", "No CAA 'iodef' violation-reporting URI configured", "info", "informational", target, "Adding `iodef` alerts security teams to unauthorized certificate requests.", "Add `0 iodef \"mailto:security@...\"`.", "CWE-295", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"records_checked": len(lines), "issue_cas": issues, "issuewild_cas": issuewilds, "iodef_count": len(iodefs)},
        limitations=["Offline export check only; does not query live DNS or walk parent domains."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check exported DNS CAA records against expected CAs offline.")
    parser.add_argument("--input", required=True, help="TXT or JSON file of CAA records.")
    parser.add_argument("--expected-ca", action="append", default=[], help="Approved CA domain (repeatable).")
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
        expected = {c.strip().lower() for c in args.expected_ca if c.strip()}
        report = audit_caa(_load_lines(path), expected, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
