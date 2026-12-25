#!/usr/bin/env python3
"""Measure HTTP 429 and RateLimit header coverage across OpenAPI specs (API4:2023).

Prioritizes unthrottled auth/OTP/login/search/export/write operations and outputs
per-tag coverage percentages.

Usage example:
    python3 scripts/04_api_openapi/openapi_rate_limit_coverage.py --spec openapi.json --format json

Limitations & false-positive notes:
- Reflects OpenAPI documentation only; WAF/gateway rate limits may exist without 429 docs.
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

TOOL_NAME = "openapi_rate_limit_coverage"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
SENSITIVE_OP_RE = re.compile(r"(login|signin|signup|register|otp|mfa|token|reset|forgot|password|search|export|report|email|sms)", re.IGNORECASE)
RL_HDR_RE = re.compile(r"^(?:x-)?ratelimit-|retry-after$", re.IGNORECASE)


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


def audit_rate_limits(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    total_ops = 0
    covered_429 = 0
    with_rl_headers = 0
    tag_stats: dict[str, dict[str, int]] = {}

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            verb = method.lower()
            if verb not in HTTP_METHODS or not isinstance(op, dict):
                continue
            total_ops += 1
            op_label = f"{verb.upper()} {path_key}"
            responses = op.get("responses") or {}
            has_429 = "429" in responses
            has_hdr = False
            for resp_obj in responses.values():
                if isinstance(resp_obj, dict):
                    for hname in (resp_obj.get("headers") or {}):
                        if RL_HDR_RE.match(str(hname)):
                            has_hdr = True
            if has_429:
                covered_429 += 1
            if has_hdr:
                with_rl_headers += 1

            for tag in (op.get("tags") or ["untagged"]):
                ts = tag_stats.setdefault(str(tag), {"total": 0, "with_429": 0})
                ts["total"] += 1
                if has_429:
                    ts["with_429"] += 1

            if not has_429:
                is_sens = bool(SENSITIVE_OP_RE.search(path_key)) or verb in {"post", "put", "patch"}
                findings.append(
                    Finding(
                        rule_id="RL-HIGH-VALUE-MISSING-429" if SENSITIVE_OP_RE.search(path_key) else "RL-MISSING-429",
                        title=f"Operation lacks HTTP 429 rate-limit contract: {op_label}",
                        severity="medium" if SENSITIVE_OP_RE.search(path_key) else ("low" if is_sens else "info"),
                        status="potential",
                        target=op_label,
                        description="Missing 429 response documentation (OWASP API4:2023).",
                        remediation="Enforce rate/quota limits and document HTTP 429 with `Retry-After` / `RateLimit-*` headers.",
                        cwe="CWE-770",
                        confidence="medium",
                        false_positive_notes="Infrastructure/WAF throttling may still protect this route at runtime.",
                    )
                )

    pct = round((covered_429 / total_ops) * 100.0, 2) if total_ops else 0.0
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "total_operations": total_ops,
            "operations_with_429": covered_429,
            "operations_with_rl_headers": with_rl_headers,
            "coverage_429_percent": pct,
            "by_tag": tag_stats,
        },
        limitations=["Reviews OpenAPI contract metadata only; does not send load/rate-limit probes."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Measure HTTP 429 and rate-limit header coverage in OpenAPI specs.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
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
        report = audit_rate_limits(load_spec(path), str(path))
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
