#!/usr/bin/env python3
"""Validate OASIS SARIF v2.1.0 report structure offline (stdlib only).

Checks required top-level fields (`version == "2.1.0"`, `runs` array),
`tool.driver.name`, duplicate rule IDs, `results[].ruleId` cross-referencing
against `driver.rules`, valid `level` values (`error`/`warning`/`note`/`none`),
`message.text` presence, and `physicalLocation.artifactLocation.uri` / positive
`startLine` bounds.

Usage example:
    python3 scripts/09_validation_evidence/sarif_validator.py --input scan.sarif --format json

Limitations & false-positive notes:
- Performs strict core-spec structural checks without requiring full JSON Schema
  download or network access.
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
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "sarif_validator"
TOOL_VERSION = "0.1.0"
VALID_LEVELS = {"error", "warning", "note", "none"}


def validate_sarif(data: Any) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(data, dict):
        errors.append("SARIF root must be a JSON object.")
        return {"valid": False, "errors": errors, "warnings": warnings, "run_count": 0, "result_count": 0}

    if data.get("version") != "2.1.0":
        errors.append(f"Expected version '2.1.0', got {data.get('version')!r}.")
    if "$schema" not in data:
        warnings.append("Missing optional '$schema' URI.")

    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("'runs' must be a non-empty array.")
        return {"valid": False, "errors": errors, "warnings": warnings, "run_count": 0, "result_count": 0}

    total_results = 0
    for r_idx, run in enumerate(runs):
        prefix = f"runs[{r_idx}]"
        if not isinstance(run, dict):
            errors.append(f"{prefix} must be an object.")
            continue
        driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
        if not isinstance(driver, dict) or not driver.get("name"):
            errors.append(f"{prefix}.tool.driver.name is required.")
            defined_rules: set[str] = set()
        else:
            defined_rules = set()
            for rl_idx, rule in enumerate(driver.get("rules") or []):
                if not isinstance(rule, dict) or not rule.get("id"):
                    errors.append(f"{prefix}.tool.driver.rules[{rl_idx}] missing 'id'.")
                    continue
                rid = str(rule["id"])
                if rid in defined_rules:
                    errors.append(f"{prefix}.tool.driver.rules contains duplicate rule id '{rid}'.")
                defined_rules.add(rid)

        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"{prefix}.results must be an array.")
            continue
        total_results += len(results)
        for i, res in enumerate(results):
            rp = f"{prefix}.results[{i}]"
            if not isinstance(res, dict):
                errors.append(f"{rp} must be an object.")
                continue
            rid = res.get("ruleId")
            if not rid:
                warnings.append(f"{rp} omits 'ruleId'.")
            elif defined_rules and str(rid) not in defined_rules:
                warnings.append(f"{rp}.ruleId '{rid}' not declared in driver.rules.")
            msg = res.get("message")
            if not isinstance(msg, dict) or not (msg.get("text") or msg.get("id")):
                errors.append(f"{rp}.message requires 'text' or 'id'.")
            if "level" in res and str(res["level"]) not in VALID_LEVELS:
                errors.append(f"{rp}.level {res['level']!r} not in {sorted(VALID_LEVELS)}.")
            for l_idx, loc in enumerate(res.get("locations") or []):
                phys = loc.get("physicalLocation") if isinstance(loc, dict) else None
                if not isinstance(phys, dict):
                    continue
                art = phys.get("artifactLocation")
                if not isinstance(art, dict) or not art.get("uri"):
                    errors.append(f"{rp}.locations[{l_idx}].physicalLocation.artifactLocation.uri is required.")
                reg = phys.get("region")
                if isinstance(reg, dict) and "startLine" in reg:
                    sl = reg["startLine"]
                    if isinstance(sl, bool) or not isinstance(sl, int) or sl < 1:
                        errors.append(f"{rp}.locations[{l_idx}].physicalLocation.region.startLine must be integer >= 1.")

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "validated_at": utc_now_iso(),
        "valid": len(errors) == 0,
        "run_count": len(runs),
        "result_count": total_results,
        "errors": errors,
        "warnings": warnings,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate OASIS SARIF v2.1.0 report structure offline.")
    parser.add_argument("--input", required=True, help="Path to SARIF JSON file.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="Optional output file path.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("SARIF file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        result = validate_sarif(data)
    except json.JSONDecodeError as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR

    if args.format == "json":
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Valid SARIF 2.1.0: {result['valid']} (runs={result['run_count']}, results={result['result_count']})",
        ]
        for e in result["errors"]:
            lines.append(f"  ERROR: {e}")
        for w in result["warnings"]:
            lines.append(f"  WARN: {w}")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
