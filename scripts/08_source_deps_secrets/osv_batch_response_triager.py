#!/usr/bin/env python3
"""Triage saved OSV `/v1/querybatch` JSON responses into prioritized SENTINEL-X findings.

Accepts OSV batch output `{"results": [{"vulns": [{"id": "GHSA-...", ...}]}]}` and optional
matching `--queries` JSON (`{"queries": [{"package": {"name": ..., "ecosystem": ...}, "version": ...}]}`)
to label findings with exact package names/versions. Optional `--kev` JSON enriches priority!

Usage example:
    python3 scripts/08_source_deps_secrets/osv_batch_response_triager.py \
        --input osv_response.json --queries osv_queries.json --format json

Limitations & false-positive notes:
- Offline triage only; `/v1/querybatch` returns minimal `{id, modified}` stubs unless enriched
  via full OSV records (`summary`, `aliases`, `severity`, `database_specific.severity`).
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

TOOL_NAME = "osv_batch_response_triager"
TOOL_VERSION = "0.1.0"


def _map_severity(vuln: dict[str, Any], kev_hit: bool) -> str:
    if kev_hit:
        return "critical"
    db_sev = str(((vuln.get("database_specific") or {}).get("severity")) or "").upper()
    if db_sev == "CRITICAL":
        return "critical"
    if db_sev == "HIGH":
        return "high"
    if db_sev in {"MODERATE", "MEDIUM"}:
        return "medium"
    if db_sev == "LOW":
        return "low"
    return "medium"


def triage_osv(
    resp: dict[str, Any],
    queries: list[dict[str, Any]] | None,
    kev_cves: set[str],
    target: str,
) -> ToolReport:
    started = utc_now_iso()
    results = resp.get("results")
    if not isinstance(results, list):
        raise ValueError("OSV batch response must contain a 'results' array.")

    findings: list[Finding] = []
    affected_pkgs = 0
    total_vulns = 0

    for idx, res in enumerate(results):
        if not isinstance(res, dict):
            continue
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        affected_pkgs += 1
        pkg_label = f"query-{idx}"
        if queries and idx < len(queries) and isinstance(queries[idx], dict):
            pkg = queries[idx].get("package") or {}
            eco = pkg.get("ecosystem", "")
            name = pkg.get("name", f"pkg-{idx}")
            ver = queries[idx].get("version", "")
            pkg_label = f"{eco}:{name}@{ver}" if eco else f"{name}@{ver}"

        for v in vulns:
            if not isinstance(v, dict):
                continue
            total_vulns += 1
            vid = str(v.get("id", "UNKNOWN"))
            aliases = [str(a) for a in (v.get("aliases") or [])]
            all_ids = {vid, *aliases}
            kev_hit = bool(all_ids & kev_cves)
            sev = _map_severity(v, kev_hit)
            summary = str(v.get("summary") or f"Advisory {vid} matched dependency {pkg_label}.")[:200]
            findings.append(
                Finding(
                    rule_id="OSV-KEV-MATCH" if kev_hit else "OSV-ADVISORY-MATCH",
                    title=f"{vid} affects {pkg_label}" + (" [CISA KEV]" if kev_hit else ""),
                    severity=sev,
                    status="potential",
                    target=pkg_label,
                    description=summary,
                    remediation="Upgrade the affected dependency to a patched version and confirm reachability.",
                    cwe="CWE-1104",
                    confidence="high" if queries else "medium",
                    evidence={"id": vid, "aliases": aliases, "in_kev": kev_hit, "modified": v.get("modified")},
                    false_positive_notes="Verify vulnerable function/code path is actually reachable in runtime builds.",
                )
            )

    findings.sort(key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f.severity, 5), f.target))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"queries_in_response": len(results), "affected_packages": affected_pkgs, "total_advisory_hits": total_vulns, "kev_catalog_size": len(kev_cves)},
        limitations=["Offline triage only; querybatch stubs omit full CVSS vectors unless enriched."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Triage saved OSV /v1/querybatch JSON responses offline.")
    parser.add_argument("--input", required=True, help="OSV batch response JSON file.")
    parser.add_argument("--queries", help="Optional matching OSV batch queries JSON file.")
    parser.add_argument("--kev", help="Optional offline CISA KEV JSON catalog.")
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
        resp = json.loads(path.read_text(encoding="utf-8"))
        queries = None
        if args.queries:
            qdata = json.loads(Path(args.queries).read_text(encoding="utf-8"))
            queries = qdata.get("queries") if isinstance(qdata, dict) else qdata
        kev_set: set[str] = set()
        if args.kev:
            kdata = json.loads(Path(args.kev).read_text(encoding="utf-8"))
            for item in (kdata.get("vulnerabilities") or []):
                if isinstance(item, dict) and item.get("cveID"):
                    kev_set.add(str(item["cveID"]))
        report = triage_osv(resp, queries, kev_set, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
