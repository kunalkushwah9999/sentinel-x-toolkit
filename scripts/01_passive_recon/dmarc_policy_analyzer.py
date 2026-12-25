#!/usr/bin/env python3
"""Analyze DMARC TXT records offline against RFC 7489 best practices.

Usage example:
    python3 scripts/01_passive_recon/dmarc_policy_analyzer.py \
        --record "v=DMARC1; p=none; rua=mailto:dmarc@example.test" --format json

Limitations & false-positive notes:
- Offline syntax and policy audit only; does not verify external authorization
  records (`_report._dmarc`) for cross-domain `rua`/`ruf` destinations.
- `p=none` is expected during initial DMARC monitoring before ramping to reject.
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

TOOL_NAME = "dmarc_policy_analyzer"
TOOL_VERSION = "0.1.0"


def parse_dmarc(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    cleaned = record.strip().strip('"')
    for part in cleaned.split(";"):
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def analyze_dmarc(record: str, target: str) -> ToolReport:
    started = utc_now_iso()
    tags = parse_dmarc(record)
    findings: list[Finding] = []

    if tags.get("v", "").upper() != "DMARC1":
        raise ValueError("DMARC record must start with `v=DMARC1`.")

    policy = tags.get("p", "").lower()
    if policy not in {"none", "quarantine", "reject"}:
        findings.append(
            Finding(
                rule_id="DMARC-INVALID-POLICY",
                title=f"Missing or invalid DMARC policy 'p={policy}'",
                severity="high",
                status="verified",
                target=target,
                description="DMARC requires `p=none`, `p=quarantine`, or `p=reject`.",
                remediation="Set a valid `p=` policy (target `quarantine` or `reject`).",
                cwe="CWE-290",
                confidence="high",
            )
        )
    elif policy == "none":
        findings.append(
            Finding(
                rule_id="DMARC-MONITOR-ONLY",
                title="DMARC policy is monitoring-only (p=none)",
                severity="medium",
                status="verified",
                target=target,
                description="Spoofed messages failing SPF/DKIM are not quarantined or rejected.",
                remediation="Review aggregate reports and ramp to `p=quarantine` then `p=reject`.",
                cwe="CWE-290",
                confidence="high",
                false_positive_notes="Normal during initial onboarding while enumerating legitimate senders.",
            )
        )

    sp = tags.get("sp", policy).lower()
    if sp == "none" and policy in {"quarantine", "reject"}:
        findings.append(
            Finding(
                rule_id="DMARC-WEAK-SUBDOMAIN-POLICY",
                title="Subdomain DMARC policy (sp=none) is weaker than root domain",
                severity="medium",
                status="verified",
                target=target,
                description="Attackers can still spoof subdomains even when the organizational domain enforces reject.",
                remediation="Set `sp=quarantine` or `sp=reject` unless subdomains intentionally send unaligned mail.",
                cwe="CWE-290",
                confidence="high",
            )
        )

    if "pct" in tags:
        try:
            pct = int(tags["pct"])
            if not (0 <= pct <= 100):
                raise ValueError("pct out of range")
            if pct < 100 and policy in {"quarantine", "reject"}:
                findings.append(
                    Finding(
                        rule_id="DMARC-PARTIAL-ENFORCEMENT",
                        title=f"DMARC enforces policy on only {pct}% of failing mail",
                        severity="low",
                        status="verified",
                        target=target,
                        description="Partial `pct` leaves remaining failing messages unfiltered.",
                        remediation="Ramp `pct` to 100 once false-positive monitoring is complete.",
                        cwe="CWE-290",
                        confidence="high",
                    )
                )
        except ValueError:
            findings.append(
                Finding(
                    rule_id="DMARC-INVALID-PCT",
                    title=f"Invalid DMARC pct value '{tags['pct']}'",
                    severity="low",
                    status="verified",
                    target=target,
                    description="`pct` must be an integer between 0 and 100.",
                    remediation="Fix or remove the `pct` tag.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )

    if "rua" not in tags:
        findings.append(
            Finding(
                rule_id="DMARC-MISSING-RUA",
                title="Missing aggregate reporting URI (rua)",
                severity="low",
                status="verified",
                target=target,
                description="Without `rua`, defenders lack visibility into spoofing attempts and alignment issues.",
                remediation="Configure `rua=mailto:<dmarc-reports@domain>`.",
                cwe="CWE-778",
                confidence="high",
            )
        )
    else:
        for uri in [u.strip() for u in tags["rua"].split(",") if u.strip()]:
            if not uri.lower().startswith("mailto:"):
                findings.append(
                    Finding(
                        rule_id="DMARC-BAD-RUA-SCHEME",
                        title=f"Non-mailto URI in rua: '{uri}'",
                        severity="low",
                        status="verified",
                        target=target,
                        description="RFC 7489 requires `mailto:` URIs in `rua`.",
                        remediation="Prefix reporting addresses with `mailto:`.",
                        cwe="CWE-20",
                        confidence="high",
                    )
                )

    for align_tag in ("adkim", "aspf"):
        val = tags.get(align_tag, "r").lower()
        if val not in {"r", "s"}:
            findings.append(
                Finding(
                    rule_id="DMARC-INVALID-ALIGNMENT",
                    title=f"Invalid {align_tag} alignment value '{val}'",
                    severity="low",
                    status="verified",
                    target=target,
                    description="Valid alignment modes are `r` (relaxed) or `s` (strict).",
                    remediation=f"Set `{align_tag}=r` or `{align_tag}=s`.",
                    cwe="CWE-20",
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
        metadata={"tags": tags},
        limitations=[
            "Does not perform live DNS lookups or validate external `_report._dmarc` authorization records.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze DMARC TXT records offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--record", help="DMARC TXT record string.")
    group.add_argument("--input", help="File containing a DMARC TXT record.")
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
            rec = path.read_text(encoding="utf-8").strip()
            target = str(path)
        else:
            rec = args.record
            target = "inline-dmarc"
        report = analyze_dmarc(rec, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid DMARC input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
