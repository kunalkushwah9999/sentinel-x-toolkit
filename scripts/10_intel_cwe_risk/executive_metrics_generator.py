#!/usr/bin/env python3
"""Compute concise executive KPI metrics JSON from SENTINEL-X report findings.

Emits:
- Total findings, severity distribution, non-info count
- Verified percentage vs potential percentage (honest evidence discipline!)
- Top CWE families and top affected targets
- Mean time to remediate (`mttr_days`) when findings include `first_seen` and `resolved_at`

Usage example:
    python3 scripts/10_intel_cwe_risk/executive_metrics_generator.py --input report.json --format json

Limitations & false-positive notes:
- Purely descriptive KPIs over supplied JSON; never extrapolate unverified items as confirmed risk.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "executive_metrics_generator"
TOOL_VERSION = "0.1.0"


def _parse_iso(raw: Any) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        return None


def compute_kpis(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    raw = data.get("findings")
    if not isinstance(raw, list):
        raise ValueError("Input JSON must contain a 'findings' array.")

    sevs: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    cwes: Counter[str] = Counter()
    targets: Counter[str] = Counter()
    ttrs: list[float] = []

    for f in raw:
        if not isinstance(f, dict):
            continue
        sevs[str(f.get("severity", "info")).lower()] += 1
        statuses[str(f.get("status", "potential")).lower()] += 1
        if f.get("cwe"):
            cwes[str(f["cwe"]).upper()] += 1
        if f.get("target"):
            targets[str(f["target"])] += 1
        d1 = _parse_iso(f.get("first_seen") or f.get("created_at"))
        d2 = _parse_iso(f.get("resolved_at") or f.get("closed_at"))
        if d1 and d2 and d2 >= d1:
            ttrs.append((d2 - d1).total_seconds() / 86400.0)

    total = len(raw)
    verified = statuses.get("verified", 0)
    potential = statuses.get("potential", 0)
    kpis = {
        "total_findings": total,
        "severity_counts": {k: sevs.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "verified_count": verified,
        "potential_count": potential,
        "verified_pct": round((verified / total) * 100.0, 1) if total else 0.0,
        "potential_pct": round((potential / total) * 100.0, 1) if total else 0.0,
        "top_cwes": dict(cwes.most_common(10)),
        "top_targets": dict(targets.most_common(10)),
        "mttr_days": round(statistics.mean(ttrs), 2) if ttrs else None,
        "mttr_sample_size": len(ttrs),
    }

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={"kpis": kpis},
        limitations=["MTTR requires both first_seen and resolved_at ISO-8601 timestamps."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute executive security KPIs JSON from findings.")
    parser.add_argument("--input", required=True, help="SENTINEL-X report JSON file.")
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
        report = compute_kpis(json.loads(path.read_text(encoding="utf-8")), str(path))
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
