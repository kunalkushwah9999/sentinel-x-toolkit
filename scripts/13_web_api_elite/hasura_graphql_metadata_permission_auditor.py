#!/usr/bin/env python3
"""Static Hasura GraphQL table-metadata permission auditor (API1/API3 / CWE-639).

Inspects Hasura metadata JSON/YAML files offline:
- `anonymous` role granted `select_permissions`/`insert_permissions`/`update_permissions`/`delete_permissions`
  with empty filter `{}` or wildcard `columns: "*"`
- `user` role granted `update_permissions`/`delete_permissions` with empty filter `{}` (cross-user BOLA!)

Usage example:
    python3 scripts/13_web_api_elite/hasura_graphql_metadata_permission_auditor.py --input table.yaml --format json

Limitations & false-positive notes:
- Public catalog tables intentionally granting `anonymous` read-only access should be verified manually.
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

TOOL_NAME = "hasura_graphql_metadata_permission_auditor"
TOOL_VERSION = "0.1.0"
PERM_KEYS = ("select_permissions", "insert_permissions", "update_permissions", "delete_permissions")


def _audit_table_obj(tbl: dict[str, Any], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    tname = str((tbl.get("table") or {}).get("name") or rel)
    for pk in PERM_KEYS:
        for entry in tbl.get(pk) or []:
            if not isinstance(entry, dict):
                continue
            role = str(entry.get("role") or "").lower()
            perm = entry.get("permission") or {}
            filt = perm.get("filter") if "filter" in perm else perm.get("check")
            cols = perm.get("columns")
            if role == "anonymous":
                sev = "critical" if pk != "select_permissions" else "medium"
                findings.append(Finding("HASURA-ANON-PERMISSION", f"Table '{tname}' grants anonymous '{pk}'", sev, "verified", tname, "Unauthenticated Hasura permissions expose tables directly via GraphQL.", "Remove anonymous write permissions and restrict columns/rows strictly.", "CWE-862", "high"))
            if cols == "*":
                findings.append(Finding("HASURA-WILDCARD-COLUMNS", f"Table '{tname}' role '{role}' grants wildcard columns '*'", "medium", "verified", tname, "Wildcard column grants risk excessive data exposure or mass assignment (API3).", "Enumerate explicit allowed columns.", "CWE-915", "high"))
            if pk in {"update_permissions", "delete_permissions"} and role not in {"admin", "system"} and filt == {}:
                findings.append(Finding("HASURA-EMPTY-WRITE-FILTER", f"Table '{tname}' role '{role}' has empty filter {{}} on '{pk}'", "critical", "verified", tname, "Empty write filter lets any user with that role modify/delete all rows (BOLA!).", "Scope filter to `{user_id: {_eq: X-Hasura-User-Id}}`.", "CWE-639", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    import yaml

    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else sorted(list(target_path.rglob("*.yaml")) + list(target_path.rglob("*.yml")) + list(target_path.rglob("*.json")))
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            txt = fp.read_text(encoding="utf-8")
            data = json.loads(txt) if fp.suffix.lower() == ".json" else yaml.safe_load(txt)
            objs = data if isinstance(data, list) else [data]
            for obj in objs:
                if isinstance(obj, dict) and any(k in obj for k in PERM_KEYS):
                    findings.extend(_audit_table_obj(obj, fp.name))
        except Exception as exc:
            errors.append(f"{fp.name}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-hasura-metadata", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Offline Hasura metadata audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Hasura GraphQL table metadata permissions offline.")
    parser.add_argument("--input", required=True, help="Metadata YAML/JSON file or directory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
