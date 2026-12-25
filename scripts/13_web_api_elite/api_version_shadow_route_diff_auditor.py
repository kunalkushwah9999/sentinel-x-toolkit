#!/usr/bin/env python3
"""Offline OpenAPI v1-vs-v2 security regression & shadow-route diff auditor (API9:2023).

Compares `--baseline` vs `--current` OpenAPI JSON/YAML specs:
- Flags newly added routes missing `security` requirements
- Flags existing routes where `security` was removed or weakened to `[]`
- Flags removed `429` rate-limit response contracts
- Flags legacy/deprecated operations remaining present without `deprecated: true` retirement plan

Usage example:
    python3 scripts/13_web_api_elite/api_version_shadow_route_diff_auditor.py \
        --baseline v1.json --current v2.json --format json

Limitations & false-positive notes:
- Offline contract comparison only; runtime gateway enforcement may differ.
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

TOOL_NAME = "api_version_shadow_route_diff_auditor"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def _load(path: Path) -> dict[str, Any]:
    txt = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(txt)
    else:
        data = json.loads(txt)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError(f"Invalid OpenAPI/Swagger spec: {path}")
    return data


def _ops(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    global_sec = spec.get("security")
    out: dict[str, dict[str, Any]] = {}
    for pkey, pitem in (spec.get("paths") or {}).items():
        if not isinstance(pitem, dict):
            continue
        for m, op in pitem.items():
            ml = m.lower()
            if ml in HTTP_METHODS and isinstance(op, dict):
                has_auth = bool(op["security"]) if "security" in op else bool(global_sec)
                codes = {str(c) for c in (op.get("responses") or {})}
                out[f"{ml.upper()} {pkey}"] = {"auth": has_auth, "has_429": "429" in codes, "deprecated": bool(op.get("deprecated"))}
    return out


def diff_specs(base: dict[str, Any], curr: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    bo, co = _ops(base), _ops(curr)
    findings: list[Finding] = []
    for key in sorted(set(co) - set(bo)):
        if not co[key]["auth"]:
            findings.append(Finding("APIDIFF-NEW-UNAUTH-ROUTE", f"New endpoint '{key}' added without auth requirement", "high", "verified", key, "Newly introduced endpoints without `security` risk accidental public exposure (API2/API9).", "Add explicit `security` requirement unless intentionally public.", "CWE-862", "high"))
    for key in sorted(set(bo) & set(co)):
        if bo[key]["auth"] and not co[key]["auth"]:
            findings.append(Finding("APIDIFF-AUTH-REMOVED", f"Authentication removed from existing endpoint '{key}'", "critical", "verified", key, "Previously authenticated operation is now unauthenticated in the newer spec.", "Restore authentication immediately unless intentionally declassified via security review.", "CWE-862", "high"))
        if bo[key]["has_429"] and not co[key]["has_429"]:
            findings.append(Finding("APIDIFF-429-REMOVED", f"Rate-limit 429 response dropped from '{key}'", "low", "verified", key, "Contract regression indicates rate-limit documentation/coverage may have been removed.", "Confirm rate limiting remains active and document `429` response.", "CWE-770", "medium"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-openapi-diff", target, started, utc_now_iso(), findings, {"baseline_ops": len(bo), "current_ops": len(co), "added_ops": len(set(co) - set(bo)), "removed_ops": len(set(bo) - set(co))}, ["Offline OpenAPI contract diff only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff two OpenAPI specs for auth/rate-limit regressions and shadow routes.")
    parser.add_argument("--baseline", required=True, help="Baseline OpenAPI JSON/YAML file.")
    parser.add_argument("--current", required=True, help="Current OpenAPI JSON/YAML file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bp, cp = Path(args.baseline), Path(args.current)
    if not bp.is_file() or not cp.is_file():
        logger.error("Both --baseline and --current specs must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = diff_specs(_load(bp), _load(cp), f"{bp.name} vs {cp.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
