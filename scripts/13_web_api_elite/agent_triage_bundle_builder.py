#!/usr/bin/env python3
"""Merge SENTINEL-X JSON & SARIF reports into an AI/CI-ready redacted triage bundle.

Designed specifically to connect multiple SENTINEL-X auditors into a single clean handoff
artifact for AppSec engineers, CI review bots, or AI coding assistants:
- Ingests any mix of SENTINEL-X JSON reports and SARIF v2.1.0 files
- Deduplicates findings by `(rule_id, target, cwe)` while tracking multi-tool provenance
- Scrubs potential raw bearer tokens / cookies / API keys from text fields
- Computes transparent priority score (`severity × status × confidence`) and CWE rollups
- Emits structured `review_queue` items with concise defensive verification checklists (zero exploit payloads!)

Usage example:
    python3 scripts/13_web_api_elite/agent_triage_bundle_builder.py \
        --input report1.json report2.sarif --min-severity medium --format json --output triage_bundle.json

Limitations & false-positive notes:
- Priority scores rank human review order only; `potential` items are never promoted to `verified`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    utc_now_iso,
)

TOOL_NAME = "agent_triage_bundle_builder"
TOOL_VERSION = "0.1.0"

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_WEIGHT = {"info": 5, "low": 15, "medium": 35, "high": 65, "critical": 90}
STATUS_MULT = {"verified": 1.15, "potential": 0.9, "informational": 0.4, "error": 0.2}
CONF_MULT = {"high": 1.1, "medium": 1.0, "low": 0.8}
SECRET_SCRUB_RE = re.compile(r"""(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,}|(?:api_?key|token|secret|password|cookie)\s*[:=]\s*['"]?[A-Za-z0-9._~+/=-]{8,})""")


def _scrub(val: str) -> str:
    return SECRET_SCRUB_RE.sub("<REDACTED>", val)


def _load_findings(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        tool = str(data.get("tool") or path.stem)
        return [
            {
                "rule_id": str(f.get("rule_id") or "UNKNOWN"),
                "title": _scrub(str(f.get("title") or "")),
                "severity": str(f.get("severity") or "info").lower(),
                "status": str(f.get("status") or "potential").lower(),
                "target": _scrub(str(f.get("target") or "")),
                "description": _scrub(str(f.get("description") or "")),
                "remediation": _scrub(str(f.get("remediation") or "")),
                "cwe": str(f.get("cwe")).upper() if f.get("cwe") else "UNMAPPED",
                "confidence": str(f.get("confidence") or "medium").lower(),
                "source_tool": tool,
            }
            for f in data["findings"] if isinstance(f, dict)
        ]
    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        items: list[dict[str, Any]] = []
        for run in data["runs"]:
            tool = str(((run.get("tool") or {}).get("driver") or {}).get("name") or path.stem)
            for res in run.get("results") or []:
                lvl = str(res.get("level") or "note").lower()
                sev = {"error": "high", "warning": "medium", "note": "low"}.get(lvl, "info")
                loc = ""
                locs = res.get("locations") or []
                if locs and isinstance(locs[0], dict):
                    pl = (locs[0].get("physicalLocation") or {})
                    uri = ((pl.get("artifactLocation") or {}).get("uri") or "")
                    ln = ((pl.get("region") or {}).get("startLine") or "")
                    loc = f"{uri}:{ln}" if ln else uri
                items.append({
                    "rule_id": str(res.get("ruleId") or "SARIF-RULE"),
                    "title": _scrub(str((res.get("message") or {}).get("text") or "")),
                    "severity": sev,
                    "status": "potential",
                    "target": _scrub(loc),
                    "description": _scrub(str((res.get("message") or {}).get("text") or "")),
                    "remediation": "Review source location and apply least-privilege/validation hardening.",
                    "cwe": "UNMAPPED",
                    "confidence": "medium",
                    "source_tool": tool,
                })
        return items
    raise ValueError(f"Unsupported report JSON/SARIF format: {path}")


def build_bundle(paths: list[Path], min_severity: str, max_items: int) -> ToolReport:
    started = utc_now_iso()
    min_rank = SEV_ORDER[min_severity]
    merged: dict[str, dict[str, Any]] = {}
    raw_count = 0

    for p in paths:
        for item in _load_findings(p):
            raw_count += 1
            if SEV_ORDER.get(item["severity"], 0) < min_rank:
                continue
            key_str = f"{item['rule_id']}|{item['target']}|{item['cwe']}"
            dedup_id = hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:12]
            if dedup_id not in merged:
                score = round(
                    min(
                        100.0,
                        SEV_WEIGHT.get(item["severity"], 10)
                        * STATUS_MULT.get(item["status"], 0.9)
                        * CONF_MULT.get(item["confidence"], 1.0),
                    ),
                    1,
                )
                merged[dedup_id] = {
                    "triage_id": dedup_id,
                    "priority_score": score,
                    "rule_id": item["rule_id"],
                    "title": item["title"],
                    "severity": item["severity"],
                    "status": item["status"],
                    "confidence": item["confidence"],
                    "cwe": item["cwe"],
                    "target": item["target"],
                    "remediation": item["remediation"],
                    "tools": [item["source_tool"]],
                    "verification_checklist": [
                        "Confirm whether the flagged location is reachable in production and lacks upstream middleware/gateway protection.",
                        "Verify fix using synthetic test data in a local/staging lab before marking resolved.",
                        "Keep status as 'potential' until independent reproducible evidence confirms impact.",
                    ],
                }
            elif item["source_tool"] not in merged[dedup_id]["tools"]:
                merged[dedup_id]["tools"].append(item["source_tool"])

    ranked = sorted(merged.values(), key=lambda x: (-x["priority_score"], x["rule_id"], x["target"]))
    cwe_counts = Counter(x["cwe"] for x in ranked)
    sev_counts = Counter(x["severity"] for x in ranked)
    tool_counts = Counter(t for x in ranked for t in x["tools"])

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-triage-aggregator",
        target=f"{len(paths)} report(s)",
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={
            "inputs_processed": [p.name for p in paths],
            "raw_findings_ingested": raw_count,
            "unique_findings_after_filter": len(ranked),
            "min_severity": min_severity,
            "severity_distribution": dict(sev_counts),
            "top_cwes": dict(cwe_counts.most_common(15)),
            "contributing_tools": dict(tool_counts.most_common(25)),
            "review_queue": ranked[:max_items],
            "secrets_scrubbed": True,
        },
        limitations=["Aggregates & ranks local reports only; never promotes 'potential' findings to 'verified'."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Merge SENTINEL-X JSON/SARIF reports into a redacted triage bundle.")
    parser.add_argument("--input", nargs="+", required=True, help="One or more SENTINEL-X JSON or SARIF files.")
    parser.add_argument("--min-severity", choices=tuple(SEV_ORDER), default="info")
    parser.add_argument("--max-items", type=int, default=100)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    paths = [Path(p) for p in args.input]
    if not all(p.is_file() for p in paths):
        logger.error("One or more input report files were not found.")
        return EXIT_INPUT_ERROR
    try:
        report = build_bundle(paths, args.min_severity, max(1, args.max_items))
        emit_report(report, fmt=args.format, output_path=args.output)
        return EXIT_OK
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input report: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
