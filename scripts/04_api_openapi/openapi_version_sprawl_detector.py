#!/usr/bin/env python3
"""Detect parallel API versions, deprecated routes, and shadow-API risks in OpenAPI specs (API9:2023).

Checks:
- Parallel route versions serving the same normalized resource (e.g., `/v1/users` vs `/v2/users`).
- Version auth-downgrade skew (e.g., `/v2/users` requires auth while `/v1/users` omits `security`).
- Deprecated operations (`deprecated: true`) still active without `Sunset`/`Deprecation` header docs.
- Shadow/internal/beta/debug/test path indicators (`/internal/`, `/beta/`, `/alpha/`, `/debug/`, `/old/`).

Usage example:
    python3 scripts/04_api_openapi/openapi_version_sprawl_detector.py --spec openapi.json --format json

Limitations & false-positive notes:
- Analyzes declared OpenAPI specs only; undeclared runtime shadow APIs require gateway/traffic inventory.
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

TOOL_NAME = "openapi_version_sprawl_detector"
TOOL_VERSION = "0.1.0"

VERSION_SEG_RE = re.compile(r"/(v\d+(?:\.\d+)?)(?=/|$)", re.I)
SHADOW_SEG_RE = re.compile(r"/(alpha|beta|preview|internal|private|debug|test|staging|legacy|old|tmp|temp|experimental)(?=/|$)", re.I)
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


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


def _has_auth(op: dict[str, Any], global_sec: Any) -> bool:
    if "security" in op:
        return bool(op["security"])
    return bool(global_sec)


def audit_sprawl(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    global_sec = spec.get("security")
    versions_seen: set[str] = set()
    resource_versions: dict[tuple[str, str], dict[str, bool]] = defaultdict(dict)
    deprecated_ops: list[str] = []
    shadow_paths: list[str] = []

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        sm = SHADOW_SEG_RE.search(path_key)
        if sm:
            shadow_paths.append(path_key)
            findings.append(
                Finding(
                    rule_id="API-SHADOW-ROUTE-INDICATOR",
                    title=f"Pre-release/internal route marker '/{sm.group(1)}' in '{path_key}'",
                    severity="medium" if sm.group(1).lower() in {"internal", "private", "debug", "test", "staging"} else "low",
                    status="potential",
                    target=path_key,
                    description="Improper inventory management (OWASP API9:2023): non-production or legacy routes often lack current auth/rate-limit controls.",
                    remediation="Remove non-production routes from public specs/gateways or enforce strict access controls and inventory owners.",
                    cwe="CWE-1059",
                    confidence="medium",
                    evidence={"segment": sm.group(1), "path": path_key},
                )
            )

        vm = VERSION_SEG_RE.search(path_key)
        canonical = VERSION_SEG_RE.sub("/{ver}", path_key)
        ver_label = vm.group(1).lower() if vm else "unversioned"
        if vm:
            versions_seen.add(ver_label)

        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_label = f"{ml.upper()} {path_key}"
            auth = _has_auth(op, global_sec)
            resource_versions[(ml, canonical)][ver_label] = auth

            if op.get("deprecated") is True:
                deprecated_ops.append(op_label)
                resp_headers: set[str] = set()
                for resp in (op.get("responses") or {}).values():
                    if isinstance(resp, dict):
                        for hname in (resp.get("headers") or {}):
                            resp_headers.add(str(hname).lower())
                if "sunset" not in resp_headers and "deprecation" not in resp_headers:
                    findings.append(
                        Finding(
                            rule_id="API-DEPRECATED-NO-SUNSET",
                            title=f"Deprecated operation lacks Sunset/Deprecation headers: {op_label}",
                            severity="low",
                            status="verified",
                            target=op_label,
                            description="Deprecated endpoints without sunset timelines remain exposed indefinitely (API9:2023).",
                            remediation="Document RFC 8594 `Sunset` / `Deprecation` headers and schedule decommissioning.",
                            cwe="CWE-1059",
                            confidence="high",
                            evidence={"operation": op_label},
                        )
                    )

    for (method, canonical), vmap in sorted(resource_versions.items()):
        if len(vmap) > 1:
            ver_list = sorted(vmap.keys())
            has_auth_skew = any(vmap.values()) and not all(vmap.values())
            findings.append(
                Finding(
                    rule_id="API-VERSION-AUTH-SKEW" if has_auth_skew else "API-PARALLEL-VERSIONS",
                    title=(
                        f"Auth mismatch across parallel versions for {method.upper()} {canonical}: {ver_list}"
                        if has_auth_skew
                        else f"Parallel API versions exist for {method.upper()} {canonical}: {ver_list}"
                    ),
                    severity="high" if has_auth_skew else "info",
                    status="verified" if has_auth_skew else "informational",
                    target=f"{method.upper()} {canonical}",
                    description=(
                        "One API version requires authentication while a parallel version of the same resource omits declared security (high-risk API9 bypass!)."
                        if has_auth_skew
                        else "Maintain security parity and retirement dates across concurrently exposed API versions."
                    ),
                    remediation="Enforce consistent auth/authorization across all versions and retire obsolete versions promptly.",
                    cwe="CWE-1059",
                    confidence="high",
                    evidence={"versions_auth": vmap},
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
            "versions_detected": sorted(versions_seen),
            "deprecated_operations": len(deprecated_ops),
            "shadow_paths": sorted(set(shadow_paths)),
        },
        limitations=["Offline OpenAPI review only; undeclared routes require gateway/HAR comparison."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect parallel API versions, auth skew, and shadow routes in OpenAPI.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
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
        report = audit_sprawl(load_spec(path), str(path))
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
