#!/usr/bin/env python3
"""Safely parse local MITRE CWE XML catalog dumps (`defusedxml`) into a compact JSON index.

Extracts CWE ID, Name, Abstraction, Status, Description summary, Likelihood_Of_Exploit,
and Related_Attack_Patterns (CAPEC IDs) without external DTD/entity expansion (XXE-safe!).

Usage example:
    python3 scripts/10_intel_cwe_risk/cwe_xml_catalog_parser.py \
        --input cwec_v4.xml --format json --output cwe_index.json

Limitations & false-positive notes:
- Requires `defusedxml` (refuses unsafe stdlib XML parsing).
"""

from __future__ import annotations

import argparse
import sys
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

TOOL_NAME = "cwe_xml_catalog_parser"
TOOL_VERSION = "0.1.0"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_cwe_xml(path: Path, filter_ids: set[str] | None = None) -> ToolReport:
    from defusedxml import ElementTree as SafeET

    started = utc_now_iso()
    tree = SafeET.parse(str(path))
    root = tree.getroot()
    index: dict[str, dict[str, Any]] = {}

    for elem in root.iter():
        if _local(elem.tag) != "Weakness":
            continue
        wid = elem.attrib.get("ID", "").strip()
        if not wid:
            continue
        key = f"CWE-{wid}"
        if filter_ids and key not in filter_ids:
            continue
        desc = ""
        likelihood = ""
        capecs: list[str] = []
        for child in elem:
            ctag = _local(child.tag)
            if ctag == "Description" and child.text:
                desc = " ".join(child.text.split())[:300]
            elif ctag == "Likelihood_Of_Exploit" and child.text:
                likelihood = child.text.strip()
            elif ctag == "Related_Attack_Patterns":
                for sub in child:
                    cid = sub.attrib.get("CAPEC_ID", "").strip()
                    if cid:
                        capecs.append(f"CAPEC-{cid}")
        index[key] = {
            "id": key,
            "name": elem.attrib.get("Name", ""),
            "abstraction": elem.attrib.get("Abstraction", ""),
            "status": elem.attrib.get("Status", ""),
            "likelihood_of_exploit": likelihood or None,
            "description": desc,
            "capec_ids": sorted(set(capecs)),
        }

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={
            "catalog_version": root.attrib.get("Version"),
            "weakness_count": len(index),
            "cwe_index": index,
        },
        limitations=["Uses defusedxml strictly; ignores external DTDs/entities."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely parse MITRE CWE XML catalog dumps into JSON index.")
    parser.add_argument("--input", required=True, help="Local CWE XML file.")
    parser.add_argument("--cwe", action="append", default=[], help="Optional CWE filter (e.g., CWE-79).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("CWE XML file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        filt = {c.strip().upper() if c.strip().upper().startswith("CWE-") else f"CWE-{c.strip()}" for c in args.cwe if c.strip()} or None
        report = parse_cwe_xml(path, filter_ids=filt)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("XML parse failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
