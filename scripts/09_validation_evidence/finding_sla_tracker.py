#!/usr/bin/env python3
"""Compute remediation age and SLA breach status from finding JSON timestamps offline.

Default remediation SLAs (days, overrideable via `--policy` JSON):
- `critical`: 7 days
- `high`: 30 days
- `medium`: 90 days
- `low`: 180 days

Usage example:
    python3 scripts/09_validation_evidence/finding_sla_tracker.py \
        --input findings.json --as-of 2026-12-25T00:00:00Z --format json

Limitations & false-positive notes:
- Findings lacking `first_seen` / `created_at` / report `started_at` are flagged for missing timestamp.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "finding_sla_tracker"
TOOL_VERSION = "0.1.0"
DEFAULT_SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}


def _parse_iso(raw: Any) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def track_sla(data: dict[str, Any], sla_days: dict[str, int], target: str, as_of: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    ref_now = as_of or datetime.now(timezone.utc)
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Input JSON must contain a 'findings' array.")
    default_ts = _parse_iso(data.get("started_at") or data.get("created_at"))

    findings: list[Finding] = []
    overdue = 0
    due_soon = 0
    missing_ts = 0
    tracked: list[dict[str, Any]] = []

    for idx, item in enumerate(raw_findings, 1):
        if not isinstance(item, dict):
            continue
        state = str(item.get("state", "open")).lower()
        if state in {"closed", "resolved", "fixed", "remediated"}:
            continue
        sev = str(item.get("severity", "medium")).lower()
        if sev == "info":
            continue
        limit_days = sla_days.get(sev, 90)
        ts = _parse_iso(item.get("first_seen") or item.get("created_at") or item.get("detected_at")) or default_ts
        label = f"{item.get('rule_id', f'f-{idx}')}@{item.get('target', 'unknown')}"
        if ts is None:
            missing_ts += 1
            findings.append(Finding("SLA-MISSING-TIMESTAMP", f"Finding '{label}' lacks first_seen/created_at timestamp", "low", "verified", label, "Cannot compute remediation SLA compliance without discovery date.", "Record ISO-8601 UTC `first_seen` timestamps in tracking exports.", "CWE-1059", "high"))
            continue
        age_days = (ref_now - ts).days
        remaining = limit_days - age_days
        tracked.append({"finding": label, "severity": sev, "age_days": age_days, "sla_days": limit_days, "remaining_days": remaining})
        if remaining < 0:
            overdue += 1
            findings.append(Finding("SLA-OVERDUE", f"Finding '{label}' ({sev}) overdue by {abs(remaining)} day(s)", "high" if sev in {"critical", "high"} else "medium", "verified", label, f"Open for {age_days}d against {limit_days}d SLA.", "Escalate remediation owner or record formally approved risk acceptance.", "CWE-1059", "high", evidence={"age_days": age_days, "sla_days": limit_days, "overdue_by": abs(remaining)}))
        elif remaining <= 7:
            due_soon += 1
            findings.append(Finding("SLA-DUE-SOON", f"Finding '{label}' ({sev}) due within {remaining} day(s)", "info", "informational", label, f"Approaching {limit_days}d SLA limit (age={age_days}d).", "Confirm fix is scheduled before SLA breach.", "CWE-1059", "high", evidence={"age_days": age_days, "remaining_days": remaining}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"as_of": ref_now.isoformat(), "overdue_count": overdue, "due_soon_count": due_soon, "missing_timestamp_count": missing_ts, "sla_days": sla_days, "items": tracked},
        limitations=["Uses report started_at as fallback if per-finding first_seen is omitted."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute SLA breach status from finding JSON timestamps offline.")
    parser.add_argument("--input", required=True, help="JSON report with findings array.")
    parser.add_argument("--policy", help="Optional JSON mapping severity -> SLA days.")
    parser.add_argument("--as-of", help="Optional ISO-8601 UTC reference timestamp.")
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
        sla = dict(DEFAULT_SLA_DAYS)
        if args.policy:
            pol = json.loads(Path(args.policy).read_text(encoding="utf-8"))
            sla.update({str(k).lower(): int(v) for k, v in pol.items()})
        as_of = _parse_iso(args.as_of) if args.as_of else None
        if args.as_of and as_of is None:
            raise ValueError(f"Invalid --as-of ISO timestamp: {args.as_of!r}")
        report = track_sla(json.loads(path.read_text(encoding="utf-8")), sla, str(path), as_of=as_of)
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
