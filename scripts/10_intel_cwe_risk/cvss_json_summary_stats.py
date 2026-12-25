#!/usr/bin/env python3
"""Summarize CVSS severity distributions and top CWEs across exported NVD/CVE JSON datasets.

Supports NIST NVD API v2 JSON (`vulnerabilities[].cve`) or generic arrays of
`{"id": "CVE-...", "cvss": 9.8, "severity": "CRITICAL", "cwe": "CWE-79"}`.

Usage example:
    python3 scripts/10_intel_cwe_risk/cvss_json_summary_stats.py --input nvd_dump.json --format json

Limitations & false-positive notes:
- Descriptive dataset statistics only; does not assess reachability or KEV status.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter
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

TOOL_NAME = "cvss_json_summary_stats"
TOOL_VERSION = "0.1.0"


def _extract_records(data: Any) -> list[tuple[str, float | None, str, list[str]]]:
    records: list[tuple[str, float | None, str, list[str]]] = []
    if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
        for item in data["vulnerabilities"]:
            cve = (item.get("cve") if isinstance(item, dict) else None) or {}
            cid = str(cve.get("id", "unknown"))
            metrics = cve.get("metrics") or {}
            score: float | None = None
            sev = "UNKNOWN"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                arr = metrics.get(key) or []
                if arr and isinstance(arr[0], dict):
                    cd = arr[0].get("cvssData") or {}
                    if "baseScore" in cd:
                        score = float(cd["baseScore"])
                    sev = str(cd.get("baseSeverity") or arr[0].get("baseSeverity") or sev).upper()
                    break
            cwes: list[str] = []
            for w in cve.get("weaknesses") or []:
                for d in (w.get("description") or []):
                    if isinstance(d, dict) and str(d.get("value", "")).startswith("CWE-"):
                        cwes.append(str(d["value"]))
            records.append((cid, score, sev, cwes))
    elif isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("id") or item.get("cve") or "unknown")
            score = float(item["cvss"]) if item.get("cvss") is not None else None
            sev = str(item.get("severity") or ("CRITICAL" if (score or 0) >= 9 else "HIGH" if (score or 0) >= 7 else "MEDIUM" if (score or 0) >= 4 else "LOW" if score is not None else "UNKNOWN")).upper()
            cwe = [str(item["cwe"]).upper()] if item.get("cwe") else []
            records.append((cid, score, sev, cwe))
    else:
        raise ValueError("Expected NVD API v2 JSON object or array of CVE objects.")
    return records


def summarize(data: Any, target: str) -> ToolReport:
    started = utc_now_iso()
    recs = _extract_records(data)
    sev_counts = Counter(sev for _, _, sev, _ in recs)
    cwe_counts = Counter(c for _, _, _, cwes in recs for c in cwes)
    scores = [s for _, s, _, _ in recs if s is not None]
    stats = {
        "scored_count": len(scores),
        "min": round(min(scores), 2) if scores else None,
        "max": round(max(scores), 2) if scores else None,
        "mean": round(statistics.mean(scores), 2) if scores else None,
        "median": round(statistics.median(scores), 2) if scores else None,
    }
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={
            "total_records": len(recs),
            "severity_distribution": dict(sorted(sev_counts.items())),
            "cvss_stats": stats,
            "top_cwes": dict(cwe_counts.most_common(15)),
        },
        limitations=["Aggregates exported CVSS metadata without checking exploitability or asset context."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute CVSS severity distribution stats from NVD/CVE JSON.")
    parser.add_argument("--input", required=True, help="NVD API v2 JSON or generic CVE array JSON.")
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
        report = summarize(json.loads(path.read_text(encoding="utf-8")), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
