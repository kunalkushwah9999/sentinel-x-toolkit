#!/usr/bin/env python3
"""Export an OpenAPI route-to-auth-to-OAuth-scope matrix (JSON or CSV) offline.

Highlights:
- Operations with empty/missing `security` requirements.
- Paths where some verbs enforce auth while sibling verbs (e.g. POST/DELETE) do not!
- Matrix table ready for manual access-control and RBAC review.

Usage example:
    python3 scripts/04_api_openapi/openapi_auth_matrix_exporter.py \
        --spec openapi.json --csv-output auth_matrix.csv --format json

Limitations & false-positive notes:
- Reflects declared OpenAPI contracts only; runtime API gateway auth is not visible.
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
    atomic_write_text,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "openapi_auth_matrix_exporter"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger JSON/YAML object.")
    return data


def build_auth_matrix(spec: dict[str, Any], target: str) -> tuple[ToolReport, list[dict[str, Any]]]:
    started = utc_now_iso()
    global_sec = spec.get("security")
    rows: list[dict[str, Any]] = []
    findings: list[Finding] = []
    by_path: dict[str, list[dict[str, Any]]] = {}

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            verb = method.lower()
            if verb not in HTTP_METHODS or not isinstance(op, dict):
                continue
            eff_sec = op.get("security", global_sec)
            schemes: list[str] = []
            scopes: list[str] = []
            if isinstance(eff_sec, list):
                for req in eff_sec:
                    if isinstance(req, dict):
                        for s_name, s_scopes in req.items():
                            schemes.append(str(s_name))
                            if isinstance(s_scopes, list):
                                scopes.extend(str(sc) for sc in s_scopes)
            has_auth = bool(schemes)
            row = {
                "path": path_key,
                "method": verb.upper(),
                "authenticated": has_auth,
                "schemes": sorted(set(schemes)),
                "scopes": sorted(set(scopes)),
                "tags": op.get("tags") or [],
                "operation_id": op.get("operationId") or "",
            }
            rows.append(row)
            by_path.setdefault(path_key, []).append(row)

    for path_key, ops in sorted(by_path.items()):
        auth_states = {o["authenticated"] for o in ops}
        if len(auth_states) > 1:
            unauth_verbs = [o["method"] for o in ops if not o["authenticated"]]
            auth_verbs = [o["method"] for o in ops if o["authenticated"]]
            findings.append(
                Finding(
                    rule_id="MATRIX-INCONSISTENT-PATH-AUTH",
                    title=f"Inconsistent auth across HTTP methods on '{path_key}'",
                    severity="medium",
                    status="potential",
                    target=path_key,
                    description=f"Authenticated methods={auth_verbs} vs unauthenticated methods={unauth_verbs}.",
                    remediation="Confirm unauthenticated verbs on this path are intentionally public.",
                    cwe="CWE-862",
                    confidence="medium",
                    false_positive_notes="Common for endpoints supporting public GET reads and authenticated POST/DELETE writes.",
                )
            )

    report = ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "operation_count": len(rows),
            "authenticated_count": sum(1 for r in rows if r["authenticated"]),
            "unauthenticated_count": sum(1 for r in rows if not r["authenticated"]),
            "matrix": rows,
        },
        limitations=["Reflects OpenAPI declarations only; verify enforcement at runtime."],
    )
    return report, rows


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Export OpenAPI route-to-auth-to-scope matrix.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
    parser.add_argument("--csv-output", help="Optional path to export matrix as CSV.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report, rows = build_auth_matrix(load_spec(path), str(path))
        if args.csv_output:
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["method", "path", "authenticated", "schemes", "scopes", "tags", "operation_id"])
            for r in rows:
                writer.writerow([r["method"], r["path"], r["authenticated"], ";".join(r["schemes"]), ";".join(r["scopes"]), ";".join(r["tags"]), r["operation_id"]])
            atomic_write_text(args.csv_output, buf.getvalue())
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
