#!/usr/bin/env python3
"""Cross-reference asset CVE inventories against an offline CISA KEV catalog JSON.

Supports CVE input as plain TXT (one CVE per line), CSV (first column or `cve`
header), or JSON (list of strings/objects, or SENTINEL-X report with `findings`).
Computes ransomware-use flags, overdue status relative to `--as-of` (UTC date),
and summary metrics.

Usage example:
    python3 scripts/10_intel_cwe_risk/kev_catalog_matcher.py \
        --cves asset_cves.json --kev known_exploited_vulnerabilities.json --format json

Limitations & false-positive notes:
- Matches strictly by CVE ID offline; a CVE match does not confirm exploitability
  if vendor mitigations or network controls prevent reachability.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import date, datetime, timezone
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

TOOL_NAME = "kev_catalog_matcher"
TOOL_VERSION = "0.1.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def load_cves(path: Path) -> tuple[list[str], list[str]]:
    raw = path.read_text(encoding="utf-8")
    candidates: list[str] = []
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if isinstance(data, list):
            for item in data:
                if isinstance(item, str):
                    candidates.append(item.strip())
                elif isinstance(item, dict) and (item.get("cve") or item.get("cveID")):
                    candidates.append(str(item.get("cve") or item.get("cveID")).strip())
        elif isinstance(data, dict):
            for key in ("cves", "vulnerabilities", "findings"):
                block = data.get(key)
                if isinstance(block, list):
                    for item in block:
                        if isinstance(item, str):
                            candidates.append(item.strip())
                        elif isinstance(item, dict) and (item.get("cve") or item.get("cveID")):
                            candidates.append(str(item.get("cve") or item.get("cveID")).strip())
    elif path.suffix.lower() == ".csv":
        rows = list(csv.reader(raw.splitlines()))
        if rows:
            headers = [h.strip().lower() for h in rows[0]]
            col_idx = next((i for i, h in enumerate(headers) if h in {"cve", "cve_id", "cveid"}), None)
            start = 1 if col_idx is not None else 0
            idx = col_idx if col_idx is not None else 0
            for r in rows[start:]:
                if len(r) > idx and r[idx].strip():
                    candidates.append(r[idx].strip())
    else:
        for line in raw.splitlines():
            item = line.strip()
            if item and not item.startswith("#"):
                candidates.append(item)

    valid: list[str] = []
    invalid: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        u = c.upper()
        if not CVE_RE.match(u):
            invalid.append(c)
            continue
        if u not in seen:
            seen.add(u)
            valid.append(u)
    return valid, invalid


def load_kev_index(path: Path) -> tuple[dict[str, dict[str, Any]], str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("KEV JSON must contain a 'vulnerabilities' array.")
    index: dict[str, dict[str, Any]] = {}
    for entry in data["vulnerabilities"]:
        if isinstance(entry, dict) and entry.get("cveID"):
            index[str(entry["cveID"]).upper()] = entry
    return index, str(data.get("catalogVersion", "unknown"))


def match_cves(cves: list[str], invalid: list[str], kev_idx: dict[str, dict[str, Any]], catalog_ver: str, as_of: date, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    matches: list[dict[str, Any]] = []
    overdue_count = 0
    ransomware_count = 0

    for bad in invalid:
        findings.append(
            Finding(
                rule_id="KEV-INVALID-CVE-ID",
                title=f"Malformed CVE identifier in input: '{bad}'",
                severity="info",
                status="verified",
                target=target,
                description="Expected format `CVE-YYYY-NNNN...`.",
                remediation="Clean up malformed identifiers in the asset vulnerability export.",
                confidence="high",
            )
        )

    for cve_id in cves:
        kev = kev_idx.get(cve_id)
        if not kev:
            continue
        due_raw = str(kev.get("dueDate", ""))
        is_overdue = False
        try:
            if due_raw:
                is_overdue = date.fromisoformat(due_raw) < as_of
        except ValueError:
            is_overdue = False
        ransomware = str(kev.get("knownRansomwareCampaignUse", "")).lower() == "known"
        if is_overdue:
            overdue_count += 1
        if ransomware:
            ransomware_count += 1

        matches.append(
            {
                "cveID": cve_id,
                "vendorProject": kev.get("vendorProject"),
                "product": kev.get("product"),
                "vulnerabilityName": kev.get("vulnerabilityName"),
                "dateAdded": kev.get("dateAdded"),
                "dueDate": due_raw or None,
                "overdue": is_overdue,
                "knownRansomwareCampaignUse": kev.get("knownRansomwareCampaignUse"),
                "requiredAction": kev.get("requiredAction"),
            }
        )
        findings.append(
            Finding(
                rule_id="KEV-MATCH-OVERDUE" if is_overdue else "KEV-MATCH",
                title=f"CISA KEV match: {cve_id}" + (" (OVERDUE)" if is_overdue else ""),
                severity="critical" if (ransomware or is_overdue) else "high",
                status="verified",
                target=f"{target} [{cve_id}]",
                description=(
                    f"{kev.get('vendorProject', '?')} {kev.get('product', '?')} — "
                    f"{kev.get('vulnerabilityName', '')} (dueDate={due_raw or 'n/a'}, ransomware={ransomware})."
                ),
                remediation=str(kev.get("requiredAction") or "Apply vendor patch or mitigation immediately."),
                confidence="high",
                evidence={"dueDate": due_raw, "overdue": is_overdue, "ransomware": ransomware},
                false_positive_notes="Confirm affected version is actually deployed and reachable.",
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
        metadata={
            "catalog_version": catalog_ver,
            "kev_entries": len(kev_idx),
            "input_cves": len(cves),
            "invalid_cves": len(invalid),
            "match_count": len(matches),
            "overdue_count": overdue_count,
            "ransomware_linked_count": ransomware_count,
            "as_of": as_of.isoformat(),
            "matches": matches,
        },
        limitations=[
            "Offline catalog snapshot only; refresh KEV JSON regularly.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Match asset CVEs against an offline CISA KEV JSON catalog.")
    parser.add_argument("--cves", required=True, help="TXT/CSV/JSON file of asset CVE IDs.")
    parser.add_argument("--kev", required=True, help="Offline CISA KEV JSON catalog path.")
    parser.add_argument("--as-of", help="Reference ISO date (YYYY-MM-DD) for overdue calculation (default: today UTC).")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    cves_p, kev_p = Path(args.cves), Path(args.kev)
    if not cves_p.is_file() or not kev_p.is_file():
        logger.error("Input CVE or KEV file not found.")
        return EXIT_INPUT_ERROR

    try:
        as_of = date.fromisoformat(args.as_of) if args.as_of else datetime.now(timezone.utc).date()
        cves, invalid = load_cves(cves_p)
        kev_idx, cat_ver = load_kev_index(kev_p)
        report = match_cves(cves, invalid, kev_idx, cat_ver, as_of, str(cves_p))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
