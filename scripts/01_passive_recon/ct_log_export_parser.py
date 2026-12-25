#!/usr/bin/env python3
"""Parse and deduplicate exported Certificate Transparency (CT) JSON logs offline.

Supports crt.sh-style JSON arrays (`name_value`, `common_name`, `not_after`,
`issuer_name`) and generic objects containing `dns_names` / `sans`. Splits
multiline SAN entries, normalizes hostnames, counts wildcards, flags expired
certificates in historical exports, and optionally labels hosts against `ScopeConfig`.

Usage example:
    python3 scripts/01_passive_recon/ct_log_export_parser.py \
        --input crt_export.json --scope examples/scope.example.json --format json

Limitations & false-positive notes:
- CT logs include historical/decommissioned subdomains; appearance does not mean
  a host still resolves or is in scope for active testing.
- Zero live network/CT queries are executed.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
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
from sentinelx_core.scope import ScopeConfig, ScopeConfigError

TOOL_NAME = "ct_log_export_parser"
TOOL_VERSION = "0.1.0"


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_ct_export(records: list[dict[str, Any]], target: str, *, scope: ScopeConfig | None = None, now_utc: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    host_meta: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    wildcards: set[str] = set()

    for rec in records:
        if not isinstance(rec, dict):
            continue
        raw_names: list[str] = []
        if rec.get("common_name"):
            raw_names.append(str(rec["common_name"]))
        if rec.get("name_value"):
            raw_names.extend(str(rec["name_value"]).splitlines())
        for list_key in ("dns_names", "sans"):
            if isinstance(rec.get(list_key), list):
                raw_names.extend(str(x) for x in rec[list_key])

        not_after = _parse_dt(rec.get("not_after") or rec.get("not_after_utc"))
        is_active_window = (not_after is None) or (not_after > now)

        for raw in raw_names:
            host = raw.strip().lower().rstrip(".")
            if not host or " " in host:
                continue
            is_wc = host.startswith("*.")
            if is_wc:
                wildcards.add(host)
            info = host_meta.setdefault(host, {"hostname": host, "wildcard": is_wc, "cert_count": 0, "has_unexpired_cert": False, "in_scope": None})
            info["cert_count"] += 1
            if is_active_window:
                info["has_unexpired_cert"] = True

    in_scope_count = 0
    out_of_scope_count = 0
    for host, info in sorted(host_meta.items()):
        if scope is not None:
            lookup_host = host[2:] if host.startswith("*.") else host
            ok, reason = scope.is_host_in_scope(lookup_host)
            info["in_scope"] = ok
            info["scope_reason"] = reason
            if ok:
                in_scope_count += 1
            else:
                out_of_scope_count += 1

    if wildcards:
        findings.append(
            Finding(
                rule_id="CT-WILDCARD-CERTS",
                title=f"CT export contains {len(wildcards)} wildcard hostname pattern(s)",
                severity="info",
                status="verified",
                target=target,
                description="Wildcard certificates can conceal individual subdomains from passive CT visibility.",
                remediation="Maintain an authoritative internal DNS/asset inventory alongside CT monitoring.",
                evidence={"wildcards": sorted(wildcards)[:20]},
                confidence="high",
            )
        )

    historical_only = sorted(h for h, m in host_meta.items() if not m["has_unexpired_cert"])
    if historical_only:
        findings.append(
            Finding(
                rule_id="CT-HISTORICAL-EXPIRED-ONLY",
                title=f"{len(historical_only)} hostname(s) appear only in expired CT entries",
                severity="info",
                status="verified",
                target=target,
                description="These hosts may be decommissioned; verify DNS ownership to prevent dangling records.",
                remediation="Cross-check against internal DNS and retire stale CNAME/A records.",
                evidence={"sample": historical_only[:20]},
                confidence="high",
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
            "records_processed": len(records),
            "unique_hostnames": len(host_meta),
            "wildcard_count": len(wildcards),
            "historical_expired_only_count": len(historical_only),
            "in_scope_count": in_scope_count if scope else None,
            "out_of_scope_count": out_of_scope_count if scope else None,
            "assets": [host_meta[k] for k in sorted(host_meta)],
        },
        limitations=[
            "CT data includes historical certificates and never confirms active reachability or authorization.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse and deduplicate exported CT log JSON offline.")
    parser.add_argument("--input", required=True, help="Path to CT log JSON export (list of objects).")
    parser.add_argument("--scope", help="Optional scope JSON to label hosts in/out of scope.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR

    scope: ScopeConfig | None = None
    if args.scope:
        try:
            scope = ScopeConfig.from_file(args.scope)
        except ScopeConfigError as exc:
            logger.error("Invalid scope config: %s", exc)
            return EXIT_INPUT_ERROR

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError("CT export JSON must be an array of certificate objects.")
        report = parse_ct_export(raw, str(path), scope=scope)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid CT JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
