#!/usr/bin/env python3
"""Extract unique hosts, origins, schemes, and MIME types from HAR files offline.

Privacy & safety guarantee:
- Never outputs cookies, auth headers, query values, or HTTP bodies.
- Never contacts discovered hosts; labels them in/out of scope when `--scope` is provided.

Usage example:
    python3 scripts/01_passive_recon/http_archive_asset_miner.py \
        --input traffic.har --scope examples/scope.example.json --format json

Limitations & false-positive notes:
- Reflects only requests recorded in the HAR session capture.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "http_archive_asset_miner"
TOOL_VERSION = "0.1.0"


def mine_har(har: dict[str, Any], target: str, scope: ScopeConfig | None = None) -> ToolReport:
    started = utc_now_iso()
    entries = (har.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR JSON must contain a 'log.entries' array.")

    hosts: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        parsed = urlparse(str(req.get("url", "")))
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        scheme = parsed.scheme.lower()
        origin = f"{scheme}://{host}"
        info = hosts.setdefault(host, {"host": host, "schemes": set(), "origins": set(), "request_count": 0, "mime_types": set(), "in_scope": None})
        info["schemes"].add(scheme)
        info["origins"].add(origin)
        info["request_count"] += 1
        mime = str(((resp.get("content") or {}).get("mimeType") or "")).split(";", 1)[0].strip().lower()
        if mime:
            info["mime_types"].add(mime)

    assets: list[dict[str, Any]] = []
    in_scope_cnt = 0
    out_scope_cnt = 0
    for host in sorted(hosts):
        item = hosts[host]
        if scope is not None:
            ok, reason = scope.is_host_in_scope(host)
            item["in_scope"] = ok
            item["scope_reason"] = reason
            if ok:
                in_scope_cnt += 1
            else:
                out_scope_cnt += 1
        if "http" in item["schemes"] and host not in {"localhost", "127.0.0.1", "::1"}:
            findings.append(Finding("HAR-ASSET-PLAINTEXT-HTTP", f"Host '{host}' contacted over plaintext HTTP", "medium", "verified", host, "Plaintext HTTP exposes traffic to interception.", "Enforce HTTPS with HSTS.", "CWE-319", "high"))
        assets.append(
            {
                "host": host,
                "schemes": sorted(item["schemes"]),
                "origins": sorted(item["origins"]),
                "request_count": item["request_count"],
                "mime_types": sorted(item["mime_types"]),
                "in_scope": item["in_scope"],
            }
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
            "entries_processed": len(entries),
            "unique_hosts": len(assets),
            "in_scope_hosts": in_scope_cnt if scope else None,
            "out_of_scope_hosts": out_scope_cnt if scope else None,
            "assets": assets,
            "secrets_redacted": True,
        },
        limitations=["Passive HAR summary only; external hosts are never probed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract unique hosts, origins, and MIME stats from HAR exports.")
    parser.add_argument("--input", required=True, help="Path to .har JSON file.")
    parser.add_argument("--scope", help="Optional scope JSON to label in/out-of-scope hosts.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("HAR file not found: %s", path)
        return EXIT_INPUT_ERROR
    scope: ScopeConfig | None = None
    if args.scope:
        try:
            scope = ScopeConfig.from_file(args.scope)
        except ScopeConfigError as exc:
            logger.error("Invalid scope: %s", exc)
            return EXIT_INPUT_ERROR
    try:
        har = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(har, dict):
            raise ValueError("HAR root must be a JSON object.")
        report = mine_har(har, str(path), scope=scope)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid HAR input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
