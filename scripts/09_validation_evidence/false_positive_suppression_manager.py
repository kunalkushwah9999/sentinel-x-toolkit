#!/usr/bin/env python3
"""Apply versioned, expiring false-positive suppression rules with mandatory rationale.

Suppression file JSON format:
    {
      "version": "1",
      "suppressions": [
        {
          "rule_id": "TECH-VERSION-DISCLOSURE",
          "target": "https://app.example.test/",
          "reason": "Edge proxy replaces version on CDN; verified internal ticket SEC-102",
          "owner": "appsec",
          "expires_at": "2027-06-01T00:00:00Z"
        }
      ]
    }

Rejects invalid rules missing `reason`, `owner`, or `expires_at`, flags expired suppressions
instead of silently hiding findings, and keeps full provenance of suppressed items in metadata!

Usage example:
    python3 scripts/09_validation_evidence/false_positive_suppression_manager.py \
        --findings report.json --suppressions suppressions.json --format json

Limitations & false-positive notes:
- Supports exact `rule_id` matching with optional exact or wildcard (`fnmatch`) `target` matching.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from datetime import datetime, timezone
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

TOOL_NAME = "false_positive_suppression_manager"
TOOL_VERSION = "0.1.0"


def _parse_iso(raw: str) -> datetime:
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def apply_suppressions(
    report_data: dict[str, Any],
    supp_data: dict[str, Any],
    target: str,
    now: datetime | None = None,
) -> ToolReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    raw_findings = report_data.get("findings")
    raw_rules = supp_data.get("suppressions")
    if not isinstance(raw_findings, list) or not isinstance(raw_rules, list):
        raise ValueError("Expected 'findings' array in report and 'suppressions' array in suppression file.")

    active_rules: list[dict[str, Any]] = []
    meta_findings: list[Finding] = []
    expired_count = 0
    invalid_count = 0

    for idx, rule in enumerate(raw_rules, 1):
        if not isinstance(rule, dict):
            invalid_count += 1
            continue
        rid = str(rule.get("rule_id") or "").strip()
        reason = str(rule.get("reason") or "").strip()
        owner = str(rule.get("owner") or "").strip()
        exp_raw = str(rule.get("expires_at") or "").strip()
        if not rid or not reason or not owner or not exp_raw:
            invalid_count += 1
            meta_findings.append(Finding("SUPP-INVALID-RULE", f"Suppression rule #{idx} missing required field (rule_id/reason/owner/expires_at)", "medium", "verified", f"rule-{idx}", "Governance requires mandatory rationale, owner, and expiry date on every suppression.", "Complete all required fields or delete the suppression.", "CWE-1059", "high"))
            continue
        try:
            exp_dt = _parse_iso(exp_raw)
        except ValueError:
            invalid_count += 1
            meta_findings.append(Finding("SUPP-BAD-EXPIRY", f"Suppression rule #{idx} has invalid ISO-8601 expires_at", "medium", "verified", f"rule-{idx}", "Malformed expiry prevents governance tracking.", "Use valid ISO-8601 UTC timestamp.", "CWE-20", "high"))
            continue
        if exp_dt < ref_now:
            expired_count += 1
            meta_findings.append(Finding("SUPP-EXPIRED-RULE", f"Suppression rule #{idx} ({rid}) expired on {exp_dt.date().isoformat()}", "medium", "verified", str(rule.get("target") or rid), "Expired suppressions are NOT applied; finding remains active for re-triage.", "Remediate the finding or renew suppression with fresh sign-off.", "CWE-1059", "high"))
            continue
        active_rules.append({**rule, "_rule_id": rid, "_target": str(rule.get("target") or "*")})

    kept: list[Finding] = []
    suppressed_log: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        f_rid = str(item.get("rule_id", ""))
        f_tgt = str(item.get("target", ""))
        matched = next((r for r in active_rules if r["_rule_id"] == f_rid and fnmatch.fnmatch(f_tgt, r["_target"])), None)
        if matched:
            suppressed_log.append({"rule_id": f_rid, "target": f_tgt, "owner": matched["owner"], "reason": matched["reason"], "expires_at": matched["expires_at"]})
        else:
            kept.append(
                Finding(
                    rule_id=f_rid,
                    title=str(item.get("title", f_rid)),
                    severity=str(item.get("severity", "info")),
                    status=str(item.get("status", "potential")),
                    target=f_tgt,
                    description=str(item.get("description", "")),
                    remediation=str(item.get("remediation", "")),
                    cwe=item.get("cwe"),
                    confidence=str(item.get("confidence", "medium")),
                    evidence=item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
                    false_positive_notes=str(item.get("false_positive_notes", "")),
                )
            )

    all_findings = kept + meta_findings
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=all_findings,
        metadata={
            "input_findings": len(raw_findings),
            "remaining_findings": len(kept),
            "suppressed_count": len(suppressed_log),
            "expired_rules": expired_count,
            "invalid_rules": invalid_count,
            "suppressed_items": suppressed_log,
        },
        limitations=["Expired or incomplete suppression rules are never applied silently."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Apply expiring, rationale-backed false-positive suppressions.")
    parser.add_argument("--findings", required=True, help="SENTINEL-X JSON report.")
    parser.add_argument("--suppressions", required=True, help="Suppressions policy JSON file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    fp, sp = Path(args.findings), Path(args.suppressions)
    if not fp.is_file() or not sp.is_file():
        logger.error("Both --findings and --suppressions must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = apply_suppressions(json.loads(fp.read_text(encoding="utf-8")), json.loads(sp.read_text(encoding="utf-8")), str(fp))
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
