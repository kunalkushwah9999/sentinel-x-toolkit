#!/usr/bin/env python3
"""Audit exported GraphQL introspection JSON (`__schema`) offline.

Flags:
- Presence of full schema introspection dump (remind to disable in production unless intentionally public).
- Sensitive/privileged mutation names (`deleteUser`, `grantRole`, `resetPassword`, `impersonate`, `runSql`, etc.).
- Sensitive field names exposed on object types (`passwordHash`, `secret`, `ssn`, `apiKey`, `privateKey`, etc.).
- Circular/recursive object type references that enable deeply nested DoS queries without depth limits.
- Unbounded list fields returning lists of objects without pagination arguments (`first`/`last`/`limit`).

Usage example:
    python3 scripts/04_api_openapi/graphql_introspection_json_auditor.py \
        --input introspection.json --format json --fail-on-findings

Limitations & false-positive notes:
- Schema exposure does not prove lack of resolver-level authorization; test authorization separately
  with approved accounts in authorized assessments.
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
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "graphql_introspection_json_auditor"
TOOL_VERSION = "0.1.0"

PRIV_MUTATION_RE = re.compile(r"(admin|role|perm|privilege|grant|impersonat|deleteall|purge|exec|sql|eval|shell|debug|refund|payout|transfer|resetpassword|setpassword|apikey|token)", re.I)
SENSITIVE_FIELD_RE = re.compile(r"(password_?hash|passwd|password|secret|private_?key|api_?key|access_?token|refresh_?token|ssn|social_security|credit_?card|cvv|salt|internal_?notes)", re.I)
PAGE_ARG_NAMES = {"first", "last", "limit", "pagesize", "page_size", "perpage", "per_page", "take"}


def _extract_schema(data: dict[str, Any]) -> dict[str, Any]:
    if isinstance(data.get("data"), dict) and isinstance(data["data"].get("__schema"), dict):
        return data["data"]["__schema"]
    if isinstance(data.get("__schema"), dict):
        return data["__schema"]
    if isinstance(data.get("types"), list):
        return data
    raise ValueError("JSON must contain '__schema', 'data.__schema', or a schema object with 'types'.")


def _unwrap_type(tref: dict[str, Any] | None) -> tuple[str | None, bool]:
    is_list = False
    cur = tref
    for _ in range(10):
        if not isinstance(cur, dict):
            break
        if cur.get("kind") == "LIST":
            is_list = True
        if cur.get("name"):
            return str(cur["name"]), is_list
        cur = cur.get("ofType")
    return None, is_list


def audit_introspection(schema: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    types_list = [t for t in (schema.get("types") or []) if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")]
    type_map = {str(t["name"]): t for t in types_list if t.get("name")}
    query_name = ((schema.get("queryType") or {}).get("name")) or "Query"
    mut_name = ((schema.get("mutationType") or {}).get("name")) or "Mutation"

    findings.append(
        Finding(
            rule_id="GQL-INTROSPECTION-ENABLED",
            title="GraphQL introspection schema exported/available",
            severity="low",
            status="informational",
            target=target,
            description=f"Full introspection reveals {len(types_list)} custom types; disable introspection in production unless API is intentionally public.",
            remediation="Disable introspection in production GraphQL servers (e.g., reject __schema/__type queries) while keeping schema docs private.",
            cwe="CWE-200",
            confidence="high",
            evidence={"custom_types": len(types_list)},
        )
    )

    object_edges: dict[str, set[str]] = {}
    sensitive_fields = 0
    priv_mutations = 0
    unbounded_lists = 0

    for tname, tdef in sorted(type_map.items()):
        if tdef.get("kind") != "OBJECT":
            continue
        object_edges[tname] = set()
        for fld in tdef.get("fields") or []:
            if not isinstance(fld, dict):
                continue
            fname = str(fld.get("name", ""))
            ret_name, is_list = _unwrap_type(fld.get("type"))
            if ret_name and ret_name in type_map and type_map[ret_name].get("kind") == "OBJECT":
                object_edges[tname].add(ret_name)

            if tname == mut_name and PRIV_MUTATION_RE.search(fname):
                priv_mutations += 1
                findings.append(
                    Finding(
                        rule_id="GQL-SENSITIVE-MUTATION",
                        title=f"Privileged/sensitive mutation '{fname}' exposed",
                        severity="medium",
                        status="potential",
                        target=f"{mut_name}.{fname}",
                        description="High-impact mutation warrants strict authentication, RBAC/ownership checks, and audit logging.",
                        remediation="Verify server-side resolver enforces explicit authorization on every call (never rely on hiding schema).",
                        cwe="CWE-862",
                        confidence="medium",
                        evidence={"mutation": fname, "is_deprecated": bool(fld.get("isDeprecated"))},
                    )
                )
            elif SENSITIVE_FIELD_RE.search(fname):
                sensitive_fields += 1
                findings.append(
                    Finding(
                        rule_id="GQL-SENSITIVE-FIELD",
                        title=f"Sensitive field '{tname}.{fname}' declared in GraphQL schema",
                        severity="high" if any(k in fname.lower() for k in ("password", "secret", "private_key", "cvv", "salt")) else "medium",
                        status="potential",
                        target=f"{tname}.{fname}",
                        description="Credential or PII field exists in GraphQL response type; verify field-level auth or remove from public DTO.",
                        remediation="Remove secret/hash fields from GraphQL types and apply field-level authorization to PII.",
                        cwe="CWE-200",
                        confidence="medium",
                        evidence={"type": tname, "field": fname},
                    )
                )

            if is_list and ret_name and ret_name in type_map and type_map[ret_name].get("kind") == "OBJECT":
                arg_names = {str(a.get("name", "")).lower() for a in (fld.get("args") or []) if isinstance(a, dict)}
                if not (arg_names & PAGE_ARG_NAMES) and tname == query_name:
                    unbounded_lists += 1
                    findings.append(
                        Finding(
                            rule_id="GQL-UNBOUNDED-LIST-QUERY",
                            title=f"Root list query '{tname}.{fname}' lacks pagination argument",
                            severity="medium",
                            status="potential",
                            target=f"{tname}.{fname}",
                            description="Unbounded list queries allow resource-exhaustion responses (OWASP API4:2023).",
                            remediation="Add bounded pagination arguments (`first`/`limit`) with enforced server-side maximums.",
                            cwe="CWE-770",
                            confidence="medium",
                            evidence={"field": fname, "return_type": ret_name, "args": sorted(arg_names)},
                        )
                    )

    # Detect self/mutual cycles in object graph (potential recursive depth DoS if depth limits absent)
    cycles: list[str] = []
    for a, nbrs in sorted(object_edges.items()):
        if a in nbrs:
            cycles.append(f"{a} -> {a}")
        else:
            for b in sorted(nbrs):
                if a < b and a in object_edges.get(b, set()):
                    cycles.append(f"{a} <-> {b}")
    if cycles:
        findings.append(
            Finding(
                rule_id="GQL-CIRCULAR-TYPE-GRAPH",
                title=f"Detected {len(cycles)} recursive/circular object reference(s)",
                severity="medium",
                status="potential",
                target=target,
                description="Circular type relationships permit deeply nested queries unless depth/cost limits are enforced.",
                remediation="Enforce strict query depth limits, complexity budgets, and persisted queries in production.",
                cwe="CWE-400",
                confidence="high",
                evidence={"sample_cycles": cycles[:15]},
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
            "custom_types": len(types_list),
            "privileged_mutations": priv_mutations,
            "sensitive_fields": sensitive_fields,
            "unbounded_list_queries": unbounded_lists,
            "circular_relations": len(cycles),
        },
        limitations=["Introspection JSON alone cannot verify resolver authorization or runtime query-depth limits."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit exported GraphQL introspection JSON offline.")
    parser.add_argument("--input", required=True, help="Path to GraphQL introspection JSON file.")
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
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Introspection JSON root must be an object.")
        report = audit_introspection(_extract_schema(data), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid GraphQL introspection JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
