#!/usr/bin/env python3
"""Merge overlapping NVD, OSV, and vendor security advisories by CVE/GHSA alias clusters.

Uses union-find (disjoint set) alias grouping so e.g. Advisory A (`GHSA-xxxx`, alias `CVE-2026-1`)
and Advisory B (`CVE-2026-1`, alias `PYSEC-2026-2`) collapse cleanly into ONE canonical cluster
preserving all source provenance and highest severity!

Usage example:
    python3 scripts/10_intel_cwe_risk/advisory_dedup_aggregator.py \
        --inputs nvd.json osv.json vendor.json --format json

Limitations & false-positive notes:
- Merges strictly on exact shared advisory IDs/aliases; unlinked advisories remain separate.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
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

TOOL_NAME = "advisory_dedup_aggregator"
TOOL_VERSION = "0.1.0"
SEV_RANK = {"unknown": 0, "info": 0, "low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}


def _extract_advisories(data: Any, src_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
        for item in data["vulnerabilities"]:
            if isinstance(item, dict) and isinstance(item.get("cve"), dict):
                cve = item["cve"]
                cid = str(cve.get("id", "")).upper()
                if cid:
                    sev = "unknown"
                    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
                        arr = (cve.get("metrics") or {}).get(k) or []
                        if arr and isinstance(arr[0], dict):
                            sev = str((arr[0].get("cvssData") or {}).get("baseSeverity", "unknown")).lower()
                            break
                    out.append({"id": cid, "aliases": [], "severity": sev, "source": src_name, "summary": ""})
            elif isinstance(item, dict) and item.get("cveID"):
                out.append({"id": str(item["cveID"]).upper(), "aliases": [], "severity": "critical", "source": src_name, "summary": str(item.get("vulnerabilityName", ""))[:120]})
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("id"):
                out.append({
                    "id": str(item["id"]).upper(),
                    "aliases": [str(a).upper() for a in (item.get("aliases") or [])],
                    "severity": str(item.get("severity") or ((item.get("database_specific") or {}).get("severity")) or "unknown").lower(),
                    "source": src_name,
                    "summary": str(item.get("summary", ""))[:160],
                })
    elif isinstance(data, dict) and isinstance(data.get("results"), list):
        for r in data["results"]:
            for v in (r.get("vulns") or []) if isinstance(r, dict) else []:
                if isinstance(v, dict) and v.get("id"):
                    out.append({
                        "id": str(v["id"]).upper(),
                        "aliases": [str(a).upper() for a in (v.get("aliases") or [])],
                        "severity": str(((v.get("database_specific") or {}).get("severity")) or v.get("severity") or "unknown").lower(),
                        "source": src_name,
                        "summary": str(v.get("summary", ""))[:160],
                    })
    else:
        raise ValueError(f"Unsupported advisory JSON format in {src_name}.")
    return out


def aggregate(advisories: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for adv in advisories:
        aid = adv["id"]
        find(aid)
        for al in adv["aliases"]:
            union(aid, al)

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for adv in advisories:
        groups[find(adv["id"])].append(adv)

    merged: list[dict[str, Any]] = []
    for members in groups.values():
        all_ids = sorted({m["id"] for m in members} | {a for m in members for a in m["aliases"]})
        canonical = next((i for i in all_ids if i.startswith("CVE-")), all_ids[0])
        highest_sev = max((m["severity"] for m in members), key=lambda s: SEV_RANK.get(s, 0))
        sources = sorted({m["source"] for m in members})
        summary = next((m["summary"] for m in members if m["summary"]), "")
        merged.append({"canonical_id": canonical, "aliases": all_ids, "severity": highest_sev, "sources": sources, "summary": summary})

    merged.sort(key=lambda x: (-SEV_RANK.get(x["severity"], 0), x["canonical_id"]))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={
            "raw_advisory_count": len(advisories),
            "unique_clusters": len(merged),
            "duplicates_collapsed": len(advisories) - len(merged),
            "advisories": merged,
        },
        limitations=["Clusters advisories solely by explicit shared CVE/GHSA/OSV aliases."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Merge overlapping NVD/OSV/vendor advisories by alias clusters.")
    parser.add_argument("--inputs", nargs="+", required=True, help="One or more advisory JSON files.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    try:
        all_adv: list[dict[str, Any]] = []
        for p_str in args.inputs:
            p = Path(p_str)
            if not p.is_file():
                logger.error("File not found: %s", p)
                return EXIT_INPUT_ERROR
            all_adv.extend(_extract_advisories(json.loads(p.read_text(encoding="utf-8")), p.name))
        report = aggregate(all_adv, f"{len(args.inputs)} advisory feeds")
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
