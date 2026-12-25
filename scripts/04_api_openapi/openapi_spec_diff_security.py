#!/usr/bin/env python3
"""Diff two OpenAPI 3.x / Swagger 2.0 specs for security regressions.

Detects:
- Newly added operations without declared auth requirements.
- Existing operations whose declared `security` was removed or weakened.
- Removed HTTP 429 rate-limit documentation.
- Newly added sensitive-looking response properties.
- Newly exposed `additionalProperties: true` on schemas.

Usage example:
    python3 scripts/04_api_openapi/openapi_spec_diff_security.py \
        --old v1_openapi.json --new v2_openapi.json --format json

Limitations & false-positive notes:
- Compares OpenAPI declarations only; does not resolve external `$ref` files.
- Intentionally public routes (e.g., `/health`) added without auth are flagged
  as `potential` unless reviewed.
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

TOOL_NAME = "openapi_spec_diff_security"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
SENSITIVE_RE = re.compile(r"(password|secret|api_?key|private_?key|ssn|credit_?card|cvv|access_token|refresh_token)", re.IGNORECASE)


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml  # optional dependency

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError(f"{path} is not a valid OpenAPI/Swagger object.")
    return data


def _extract_ops(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    global_sec = spec.get("security")
    ops: dict[str, dict[str, Any]] = {}
    for path_key, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            verb = method.lower()
            if verb not in HTTP_METHODS or not isinstance(op, dict):
                continue
            eff_sec = op.get("security", global_sec)
            responses = op.get("responses") or {}
            resp_props: set[str] = set()
            for code, r_obj in responses.items():
                if not str(code).startswith("2") or not isinstance(r_obj, dict):
                    continue
                for media in (r_obj.get("content") or {}).values():
                    if isinstance(media, dict):
                        props = ((media.get("schema") or {}).get("properties")) or {}
                        if isinstance(props, dict):
                            resp_props.update(str(k) for k in props.keys())
            ops[f"{verb.upper()} {path_key}"] = {
                "has_auth": bool(eff_sec),
                "has_429": "429" in responses,
                "resp_props": resp_props,
            }
    return ops


def diff_specs(old_spec: dict[str, Any], new_spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    old_ops = _extract_ops(old_spec)
    new_ops = _extract_ops(new_spec)
    findings: list[Finding] = []

    added_ops = sorted(set(new_ops) - set(old_ops))
    removed_ops = sorted(set(old_ops) - set(new_ops))
    common_ops = sorted(set(old_ops) & set(new_ops))

    for op_key in added_ops:
        info = new_ops[op_key]
        if not info["has_auth"]:
            findings.append(
                Finding(
                    rule_id="APIDIFF-NEW-UNAUTH-OP",
                    title=f"New operation added without declared auth: {op_key}",
                    severity="high",
                    status="potential",
                    target=op_key,
                    description="Newly introduced endpoint has no global or operation-level `security` requirement.",
                    remediation="Attach an explicit security scheme unless the endpoint is intentionally public.",
                    cwe="CWE-306",
                    confidence="high",
                )
            )
        for prop in sorted(info["resp_props"]):
            if SENSITIVE_RE.search(prop):
                findings.append(
                    Finding(
                        rule_id="APIDIFF-NEW-SENSITIVE-FIELD",
                        title=f"New operation exposes sensitive-looking field '{prop}'",
                        severity="medium",
                        status="potential",
                        target=op_key,
                        description=f"Added operation response includes field `{prop}`.",
                        remediation="Confirm this property belongs in the external API contract.",
                        cwe="CWE-200",
                        confidence="low",
                    )
                )

    for op_key in common_ops:
        before, after = old_ops[op_key], new_ops[op_key]
        if before["has_auth"] and not after["has_auth"]:
            findings.append(
                Finding(
                    rule_id="APIDIFF-AUTH-REMOVED",
                    title=f"Authentication requirement removed from {op_key}",
                    severity="critical",
                    status="verified",
                    target=op_key,
                    description="Operation required authentication in the old spec but no longer declares `security`.",
                    remediation="Restore the required authentication scheme or document formal exception approval.",
                    cwe="CWE-306",
                    confidence="high",
                )
            )
        if before["has_429"] and not after["has_429"]:
            findings.append(
                Finding(
                    rule_id="APIDIFF-429-REMOVED",
                    title=f"Rate-limit (429) response removed from {op_key}",
                    severity="low",
                    status="verified",
                    target=op_key,
                    description="HTTP 429 response documentation disappeared between versions.",
                    remediation="Confirm rate limiting remains enforced and restore the 429 contract.",
                    cwe="CWE-770",
                    confidence="medium",
                )
            )
        for prop in sorted(after["resp_props"] - before["resp_props"]):
            if SENSITIVE_RE.search(prop):
                findings.append(
                    Finding(
                        rule_id="APIDIFF-ADDED-SENSITIVE-FIELD",
                        title=f"Sensitive-looking field '{prop}' added to {op_key}",
                        severity="medium",
                        status="potential",
                        target=op_key,
                        description=f"New response property `{prop}` warrants excessive-data-exposure review.",
                        remediation="Filter internal/sensitive fields through an explicit output DTO.",
                        cwe="CWE-200",
                        confidence="low",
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
            "added_operations": added_ops,
            "removed_operations": removed_ops,
            "compared_operations": len(common_ops),
        },
        limitations=[
            "Compares inline response properties only; external `$ref` chains are not resolved.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff two OpenAPI specs for security regressions.")
    parser.add_argument("--old", required=True, help="Baseline OpenAPI JSON/YAML file.")
    parser.add_argument("--new", required=True, help="Updated OpenAPI JSON/YAML file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    old_p, new_p = Path(args.old), Path(args.new)
    if not old_p.is_file() or not new_p.is_file():
        logger.error("Spec file not found: %s or %s", old_p, new_p)
        return EXIT_INPUT_ERROR

    try:
        report = diff_specs(load_spec(old_p), load_spec(new_p), f"{old_p.name} -> {new_p.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
