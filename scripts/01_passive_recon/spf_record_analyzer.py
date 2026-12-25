#!/usr/bin/env python3
"""Parse and audit SPF TXT records offline against RFC 7208 hygiene rules.

Usage example:
    python3 scripts/01_passive_recon/spf_record_analyzer.py \
        --record "v=spf1 include:_spf.example.test ip4:192.0.2.1 -all" --format json

Limitations & false-positive notes:
- Offline parser: nested `include:` / `redirect=` DNS lookups are NOT expanded,
  so total recursive lookup count may exceed the direct count reported here.
- `~all` (SoftFail) is common during migration or with DMARC enforcement.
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

TOOL_NAME = "spf_record_analyzer"
TOOL_VERSION = "0.1.0"

LOOKUP_MECHS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")
MECH_RE = re.compile(r"^[+\-~?]?(?:all|a(?::[^/]+)?(?:/\d+)?|mx(?::[^/]+)?(?:/\d+)?|ptr(?::.+)?|ip4:[^ ]+|ip6:[^ ]+|include:[^ ]+|exists:[^ ]+)$", re.IGNORECASE)


def analyze_spf_records(records: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    spf_records = [r.strip().strip('"') for r in records if r.strip().strip('"').lower().startswith("v=spf1")]

    if not spf_records:
        findings.append(
            Finding(
                rule_id="SPF-MISSING",
                title="No v=spf1 record present in input",
                severity="medium",
                status="potential",
                target=target,
                description="Domains without SPF lack sender-IP authorization policies for SMTP receivers.",
                remediation="Publish a `v=spf1 ... -all` TXT record (or `v=spf1 -all` for non-sending domains).",
                cwe="CWE-290",
                confidence="high",
            )
        )
    elif len(spf_records) > 1:
        findings.append(
            Finding(
                rule_id="SPF-MULTIPLE-RECORDS",
                title=f"Multiple SPF records detected ({len(spf_records)})",
                severity="high",
                status="verified",
                target=target,
                description="RFC 7208 mandates at most one `v=spf1` TXT record per hostname; multiples cause permerror.",
                remediation="Merge all authorized senders into a single `v=spf1` record.",
                cwe="CWE-16",
                confidence="high",
            )
        )

    direct_lookups = 0
    for rec in spf_records:
        if len(rec) > 450:
            findings.append(
                Finding(
                    rule_id="SPF-RECORD-TOO-LONG",
                    title="SPF record exceeds recommended TXT length",
                    severity="low",
                    status="verified",
                    target=target,
                    description=f"Record length is {len(rec)} characters (UDP DNS truncation risk above ~450-512 bytes).",
                    remediation="Consolidate includes or replace redundant records with IP CIDRs.",
                    cwe="CWE-16",
                    confidence="medium",
                )
            )
        tokens = rec.split()[1:]
        has_all = False
        has_redirect = False
        for tok in tokens:
            low = tok.lower()
            if low.startswith("redirect="):
                has_redirect = True
                direct_lookups += 1
                continue
            if low.startswith("exp="):
                continue
            if not MECH_RE.match(low):
                findings.append(
                    Finding(
                        rule_id="SPF-SYNTAX-UNKNOWN",
                        title=f"Unrecognized SPF term: '{tok}'",
                        severity="medium",
                        status="potential",
                        target=target,
                        description="Malformed or unknown SPF mechanisms can cause permerror at mail receivers.",
                        remediation="Verify syntax against RFC 7208.",
                        cwe="CWE-20",
                        confidence="medium",
                    )
                )
                continue
            base = low.lstrip("+-~?")
            if base == "all":
                has_all = True
                if low in {"all", "+all"}:
                    findings.append(
                        Finding(
                            rule_id="SPF-PASS-ALL",
                            title="SPF uses permissive '+all' (allows any sender)",
                            severity="high",
                            status="verified",
                            target=target,
                            description="Explicit `+all` (or bare `all`) authorizes every IP on the Internet to send mail.",
                            remediation="Replace `+all` with `-all` (hard fail) or `~all` during staged rollout.",
                            cwe="CWE-290",
                            confidence="high",
                        )
                    )
                elif low == "?all":
                    findings.append(
                        Finding(
                            rule_id="SPF-NEUTRAL-ALL",
                            title="SPF uses neutral '?all' qualifier",
                            severity="medium",
                            status="verified",
                            target=target,
                            description="Neutral `?all` provides no spoofing rejection signal.",
                            remediation="Transition to `~all` and then `-all` once legitimate senders are inventoried.",
                            cwe="CWE-290",
                            confidence="high",
                        )
                    )
            if base.startswith("ptr"):
                findings.append(
                    Finding(
                        rule_id="SPF-DEPRECATED-PTR",
                        title="SPF uses deprecated 'ptr' mechanism",
                        severity="low",
                        status="verified",
                        target=target,
                        description="RFC 7208 strongly discourages `ptr` due to slowness and reliability issues.",
                        remediation="Replace `ptr` with explicit `ip4`/`ip6` ranges or `include:` mechanisms.",
                        cwe="CWE-16",
                        confidence="high",
                    )
                )
            if base in {"a", "mx", "ptr"} or base.startswith(("include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
                direct_lookups += 1

        if not has_all and not has_redirect:
            findings.append(
                Finding(
                    rule_id="SPF-MISSING-ALL",
                    title="SPF record lacks terminal 'all' or 'redirect='",
                    severity="low",
                    status="verified",
                    target=target,
                    description="Records without a fallback qualifier default to neutral for unlisted senders.",
                    remediation="Append `-all` (or `~all` during monitoring) to complete the policy.",
                    cwe="CWE-290",
                    confidence="high",
                )
            )
        if direct_lookups > 10:
            findings.append(
                Finding(
                    rule_id="SPF-LOOKUP-LIMIT-EXCEEDED",
                    title=f"Direct DNS lookup mechanisms ({direct_lookups}) exceed RFC 7208 limit of 10",
                    severity="high",
                    status="verified",
                    target=target,
                    description="Mail receivers return permerror when SPF exceeds 10 DNS-querying terms.",
                    remediation="Flatten redundant includes or consolidate sender services.",
                    cwe="CWE-16",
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
        metadata={"spf_record_count": len(spf_records), "direct_dns_lookups": direct_lookups},
        limitations=[
            "Does not recursively resolve nested `include:` or `redirect=` TXT records.",
            "Does not query live DNS.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze SPF TXT records offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--record", action="append", help="SPF TXT record string (repeatable).")
    group.add_argument("--input", help="File with one TXT record per line.")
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
            records = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
            target = str(path)
        else:
            records = args.record
            target = "inline-spf"
        report = analyze_spf_records(records, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
