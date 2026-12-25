#!/usr/bin/env python3
"""Track open/closed finding counts and remediation velocity across historical JSON snapshots.

Accepts two or more chronologically ordered SENTINEL-X JSON reports (`--snapshots s1.json s2.json ...`)
and computes per-snapshot counts by severity, net-new vs resolved deltas between consecutive runs,
and overall burn-down trend (`improving`, `worsening`, `flat`).

Usage example:
    python3 scripts/10_intel_cwe_risk/security_debt_burndown.py \
        --snapshots week1.json week2.json week3.json --format json

Limitations & false-positive notes:
- Matches findings across snapshots by `(rule_id, target)`; renaming rules or URLs creates
  synthetic resolve/add churn.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "security_debt_burndown"
TOOL_VERSION = "0.1.0"


def _extract_keys(data: dict[str, Any]) -> tuple[set[tuple[str, str]], dict[str, int]]:
    raw = data.get("findings")
    if not isinstance(raw, list):
        raise ValueError("Snapshot JSON must contain a 'findings' array.")
    keys: set[tuple[str, str]] = set()
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in raw:
        if not isinstance(f, dict):
            continue
        state = str(f.get("state", "open")).lower()
        if state in {"closed", "resolved", "fixed"}:
            continue
        sev = str(f.get("severity", "info")).lower()
        by_sev[sev] = by_sev.get(sev, 0) + 1
        keys.add((str(f.get("rule_id", "")), str(f.get("target", ""))))
    return keys, by_sev


def compute_burndown(snapshots: list[tuple[str, dict[str, Any]]]) -> ToolReport:
    started = utc_now_iso()
    timeline: list[dict[str, Any]] = []
    prev_keys: set[tuple[str, str]] | None = None
    findings: list[Finding] = []

    for label, doc in snapshots:
        keys, by_sev = _extract_keys(doc)
        non_info = sum(v for k, v in by_sev.items() if k != "info")
        new_cnt = len(keys - prev_keys) if prev_keys is not None else 0
        closed_cnt = len(prev_keys - keys) if prev_keys is not None else 0
        timeline.append({
            "snapshot": label,
            "timestamp": doc.get("started_at") or doc.get("finished_at"),
            "open_unique": len(keys),
            "non_info_count": non_info,
            "by_severity": by_sev,
            "net_new": new_cnt,
            "resolved": closed_cnt,
            "net_delta": new_cnt - closed_cnt if prev_keys is not None else 0,
        })
        prev_keys = keys

    first_open = timeline[0]["open_unique"]
    last_open = timeline[-1]["open_unique"]
    delta_total = last_open - first_open
    trend = "improving" if delta_total < 0 else ("worsening" if delta_total > 0 else "flat")

    if trend == "worsening":
        findings.append(Finding("DEBT-BURNDOWN-WORSENING", f"Open security debt increased ({first_open} -> {last_open})", "medium", "verified", timeline[-1]["snapshot"], f"Net open unique findings grew by +{delta_total} across {len(timeline)} snapshots.", "Prioritize remediation of newly introduced critical/high findings before expanding backlog.", "CWE-1059", "high", evidence={"first": first_open, "last": last_open, "delta": delta_total}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=f"{len(timeline)} snapshots",
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"trend": trend, "total_delta": delta_total, "timeline": timeline},
        limitations=["Tracks unique (rule_id, target) keys across supplied snapshot order."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute security debt burn-down trends across JSON snapshots.")
    parser.add_argument("--snapshots", nargs="+", required=True, help="Two or more chronological SENTINEL-X JSON reports.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    if len(args.snapshots) < 2:
        logger.error("Provide at least two snapshots.")
        return EXIT_INPUT_ERROR
    try:
        snaps = [(Path(p).name, json.loads(Path(p).read_text(encoding="utf-8"))) for p in args.snapshots]
        report = compute_burndown(snaps)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
