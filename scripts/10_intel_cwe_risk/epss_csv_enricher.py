#!/usr/bin/env python3
"""Enrich CVE lists with Exploit Prediction Scoring System (EPSS) scores from offline CSV exports.

Accepts CVE TXT/JSON list (`CVE-2024-...`) and FIRST.org EPSS CSV export (`cve,epss,percentile`,
skipping `#model_version:...` comment headers automatically!).

Usage example:
    python3 scripts/10_intel_cwe_risk/epss_csv_enricher.py \
        --cves cves.txt --epss epss_scores.csv --threshold 0.1 --format json

Limitations & false-positive notes:
- EPSS estimates exploitation probability within 30 days, NOT impact or asset exposure;
  always pair with CVSS, CISA KEV, and business criticality.
"""

from __future__ import annotations

import argparse
import csv
import io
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

TOOL_NAME = "epss_csv_enricher"
TOOL_VERSION = "0.1.0"


def _load_epss(path: Path) -> dict[str, tuple[float, float]]:
    lines = [ln for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    scores: dict[str, tuple[float, float]] = {}
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        cve = (row.get("cve") or "").strip().upper()
        if not cve:
            continue
        try:
            epss = float(row.get("epss", 0))
            pct = float(row.get("percentile", 0))
        except ValueError:
            continue
        scores[cve] = (epss, pct)
    return scores


def _load_cves(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        raw = data if isinstance(data, list) else data.get("cves", [])
        return sorted({str(x).strip().upper() for x in raw if str(x).strip()})
    return sorted({ln.strip().upper() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")})


def enrich(cves: list[str], epss_map: dict[str, tuple[float, float]], threshold: float, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    enriched: list[dict[str, Any]] = []
    missing: list[str] = []

    for cve in cves:
        if cve not in epss_map:
            missing.append(cve)
            continue
        epss, pct = epss_map[cve]
        enriched.append({"cve": cve, "epss": round(epss, 5), "percentile": round(pct, 5)})
        if epss >= threshold:
            sev = "critical" if epss >= 0.5 else ("high" if epss >= 0.2 else "medium")
            findings.append(Finding("EPSS-HIGH-PROBABILITY", f"{cve} has elevated EPSS score ({epss:.4f}, p{pct * 100:.1f})", sev, "verified", cve, f"EPSS probability {epss:.4f} exceeds triage threshold {threshold}.", "Prioritize patching/mitigation review and verify asset exposure and reachability.", "CWE-1104", "high", evidence={"epss": round(epss, 5), "percentile": round(pct, 5)}))

    enriched.sort(key=lambda x: x["epss"], reverse=True)
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"cves_input": len(cves), "matched_count": len(enriched), "unmatched_cves": missing, "threshold": threshold, "scores": enriched},
        limitations=["Offline CSV lookup only; EPSS scores reflect the export snapshot date."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Enrich CVE lists with offline EPSS CSV scores.")
    parser.add_argument("--cves", required=True, help="TXT or JSON list of CVE IDs.")
    parser.add_argument("--epss", required=True, help="Offline FIRST.org EPSS CSV file.")
    parser.add_argument("--threshold", type=float, default=0.1, help="EPSS score alert threshold (default: 0.1).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    cp, ep = Path(args.cves), Path(args.epss)
    if not cp.is_file() or not ep.is_file():
        logger.error("Both --cves and --epss must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = enrich(_load_cves(cp), _load_epss(ep), args.threshold, str(cp))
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
