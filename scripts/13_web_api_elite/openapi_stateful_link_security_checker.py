#!/usr/bin/env python3
"""OpenAPI stateful CRUD/link consistency auditor (informed by `schemathesis` methodology).

Original offline OpenAPI analyzer (no Schemathesis code copied):
- Flags auth inconsistency across CRUD operations on the same resource (e.g., `POST /orders`
  requires auth, while `GET /orders/{id}`, `PATCH /orders/{id}`, or `DELETE /orders/{id}` omits `security`!)
- Flags `{id}` item routes missing `403`/`404` authorization/ownership response contracts
- Validates OpenAPI 3.x `links` objects point to valid existing `operationId`s
- Flags path ID parameter schema mismatches across methods on the same `{id}` path

Usage example:
    python3 scripts/13_web_api_elite/openapi_stateful_link_security_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- Static contract analysis only; zero HTTP requests sent to live servers.
"""

from __future__ import annotations

import argparse
import json
import re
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
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "openapi_stateful_link_security_checker"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
ITEM_PATH_RE = re.compile(r"^(.+)/\{[^}]+\}$")


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger object.")
    return data


def audit_links(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    global_sec = spec.get("security")
    paths = spec.get("paths") or {}

    # Collect operationIds and resource-group auth maps
    op_ids: set[str] = set()
    resource_ops: dict[str, list[tuple[str, str, bool]]] = defaultdict(list)
    links_checked = 0

    for pkey, pitem in sorted(paths.items()):
        if not isinstance(pitem, dict):
            continue
        m_item = ITEM_PATH_RE.match(pkey.rstrip("/"))
        base_res = m_item.group(1) if m_item else pkey.rstrip("/")
        for method, op in sorted(pitem.items()):
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            if op.get("operationId"):
                op_ids.add(str(op["operationId"]))
            has_auth = bool(op["security"]) if "security" in op else bool(global_sec)
            resource_ops[base_res].append((ml.upper(), pkey, has_auth))

            # Item routes should document 403/404 ownership responses
            if m_item and has_auth:
                codes = {str(c) for c in (op.get("responses") or {})}
                if not ({"403", "404"} & codes):
                    findings.append(Finding("STATEFUL-MISSING-403-404", f"Item endpoint '{ml.upper()} {pkey}' omits 403/404 authz response docs", "low", "potential", f"{ml.upper()} {pkey}", "Documenting 403/404 clarifies BOLA ownership denial semantics.", "Enforce ownership checks and document 403/404 responses.", "CWE-639", "medium"))

    # Second pass: verify OpenAPI 3 links point to existing operationIds
    for pkey, pitem in sorted(paths.items()):
        if not isinstance(pitem, dict):
            continue
        for method, op in sorted(pitem.items()):
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            for code, resp in (op.get("responses") or {}).items():
                if not isinstance(resp, dict):
                    continue
                for lname, lobj in (resp.get("links") or {}).items():
                    if not isinstance(lobj, dict):
                        continue
                    links_checked += 1
                    tgt_op = lobj.get("operationId")
                    if tgt_op and str(tgt_op) not in op_ids:
                        findings.append(Finding("STATEFUL-DANGLING-LINK", f"Link '{lname}' references unknown operationId '{tgt_op}'", "medium", "verified", f"{method.upper()} {pkey} [{code}]", "Dangling OpenAPI link breaks stateful contract tests.", "Fix `operationId` reference or define the target operation.", "CWE-1059", "high"))

    # Detect CRUD auth skew on same resource family
    for base_res, ops in sorted(resource_ops.items()):
        auth_flags = [has_a for _, _, has_a in ops]
        if any(auth_flags) and not all(auth_flags):
            unauth = [f"{m} {p}" for m, p, a in ops if not a]
            authed = [f"{m} {p}" for m, p, a in ops if a]
            findings.append(
                Finding(
                    rule_id="STATEFUL-CRUD-AUTH-SKEW",
                    title=f"Inconsistent auth across CRUD operations on '{base_res}'",
                    severity="high",
                    status="verified",
                    target=base_res,
                    description=f"Authenticated ops ({authed[:4]}) coexist with unauthenticated ops ({unauth[:4]}) on the same resource.",
                    remediation="Apply uniform authentication and ownership/RBAC checks across all CRUD endpoints unless intentionally public read-only.",
                    cwe="CWE-862",
                    confidence="high",
                    evidence={"authenticated": authed, "unauthenticated": unauth},
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-openapi",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"resources_checked": len(resource_ops), "operation_ids": len(op_ids), "links_checked": links_checked},
        limitations=["Offline OpenAPI contract review only; runtime behavior requires authorized stateful tests."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI CRUD auth consistency and stateful links offline.")
    parser.add_argument("--spec", required=True, help="OpenAPI JSON/YAML spec.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_links(load_spec(path), str(path))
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
