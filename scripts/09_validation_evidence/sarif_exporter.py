#!/usr/bin/env python3
"""Convert SENTINEL-X JSON reports into OASIS SARIF v2.1.0 format.

Usage example:
    python3 scripts/09_validation_evidence/sarif_exporter.py \
        --input report.json --output report.sarif

Limitations & false-positive notes:
- Severity mapping follows GitHub Code Scanning / SARIF conventions
  (`critical`/`high` -> `error`, `medium` -> `warning`, `low`/`info` -> `note`).
- Targets without `path:line` syntax are recorded as artifact URIs with line 1.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    atomic_write_text,
    configure_logging,
)

TOOL_NAME = "sarif_exporter"
TOOL_VERSION = "0.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SEV_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
LOC_LINE_RE = re.compile(r"^(?P<uri>.+):(?P<line>\d+)$")


def convert_to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Input JSON report must contain a 'findings' list.")
    tool_name = str(report.get("tool", "sentinel-x"))
    tool_version = str(report.get("version", "0.1.0"))

    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id", "SENTINELX-RULE"))
        severity = str(item.get("severity", "medium")).lower()
        level = SEV_TO_LEVEL.get(severity, "warning")

        if rule_id not in rules_map:
            tags = ["security", "sentinel-x"]
            if item.get("cwe"):
                tags.append(str(item["cwe"]))
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": str(item.get("title", rule_id))},
                "help": {"text": str(item.get("remediation", "Review and remediate finding."))},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": tags},
            }

        target_str = str(item.get("target", "unknown"))
        m = LOC_LINE_RE.match(target_str)
        if m and not target_str.startswith(("http://", "https://")):
            uri = m.group("uri")
            start_line = max(1, int(m.group("line")))
        else:
            uri = target_str
            start_line = 1

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": str(item.get("description", item.get("title", rule_id)))},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
                "properties": {
                    "sentinelx_status": str(item.get("status", "potential")),
                    "sentinelx_severity": severity,
                    "sentinelx_confidence": str(item.get("confidence", "medium")),
                    "cwe": item.get("cwe"),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": f"SENTINEL-X/{tool_name}",
                        "version": tool_version,
                        "informationUri": "https://github.com/kunalkushwah9999/sentinel-x-toolkit",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Convert SENTINEL-X JSON reports to SARIF v2.1.0.")
    parser.add_argument("--input", required=True, help="Input SENTINEL-X JSON report.")
    parser.add_argument("--output", help="Output .sarif file path (prints to stdout if omitted).")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    in_path = Path(args.input)
    if not in_path.is_file():
        logger.error("Report file not found: %s", in_path)
        return EXIT_INPUT_ERROR

    try:
        report = json.loads(in_path.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("Input JSON root must be an object.")
        sarif = convert_to_sarif(report)
        rendered = json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            atomic_write_text(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input report: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
