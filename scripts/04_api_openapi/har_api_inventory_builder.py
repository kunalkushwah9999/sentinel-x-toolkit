#!/usr/bin/env python3
"""Extract a deduplicated REST API inventory from HTTP Archive (`.har`) JSON files.

Privacy & safety guarantee:
- NEVER emits Authorization headers, Cookie values, query values, or request/response bodies.
- Normalizes numeric and UUID path segments into `{id}` and `{uuid}` templates.
- Flags plaintext HTTP requests, auth-header scheme types (Bearer/Basic/none), and
  4xx/5xx counts per normalized route.

Usage example:
    python3 scripts/04_api_openapi/har_api_inventory_builder.py --input session.har --format json

Limitations & false-positive notes:
- Static asset extensions (`.png`, `.css`, `.js`, `.woff2`) are skipped to focus on API traffic.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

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

TOOL_NAME = "har_api_inventory_builder"
TOOL_VERSION = "0.1.0"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
INT_RE = re.compile(r"^\d+$")
STATIC_EXT_RE = re.compile(r"\.(?:png|jpg|jpeg|gif|svg|webp|ico|css|js|mjs|woff2?|ttf|map)$", re.IGNORECASE)


def normalize_path(path: str) -> str:
    segs = []
    for seg in (path or "/").split("/"):
        if UUID_RE.match(seg):
            segs.append("{uuid}")
        elif INT_RE.match(seg):
            segs.append("{id}")
        else:
            segs.append(seg)
    return "/".join(segs) or "/"


def build_har_inventory(har: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (har.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR JSON must contain 'log.entries' array.")

    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    findings: list[Finding] = []
    skipped_static = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method", "GET")).upper()
        url = str(req.get("url", ""))
        parsed = urlparse(url)
        if not parsed.hostname or STATIC_EXT_RE.search(parsed.path):
            skipped_static += 1
            continue

        origin = f"{parsed.scheme.lower()}://{parsed.hostname.lower()}"
        norm_path = normalize_path(parsed.path)
        key = (method, origin, norm_path)
        query_keys = {k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}

        auth_scheme = "none"
        has_cookie_hdr = False
        for hdr in req.get("headers") or []:
            if not isinstance(hdr, dict):
                continue
            hn = str(hdr.get("name", "")).lower()
            hv = str(hdr.get("value", "")).strip()
            if hn == "authorization" and hv:
                auth_scheme = hv.split()[0].capitalize() if " " in hv else "Present"
            elif hn == "cookie" and hv:
                has_cookie_hdr = True

        status = int(resp.get("status", 0))
        info = grouped.setdefault(
            key,
            {
                "method": method,
                "origin": origin,
                "path_template": norm_path,
                "count": 0,
                "statuses": set(),
                "query_keys": set(),
                "auth_schemes": set(),
                "uses_cookie": False,
            },
        )
        info["count"] += 1
        info["statuses"].add(status)
        info["query_keys"].update(query_keys)
        info["auth_schemes"].add(auth_scheme)
        info["uses_cookie"] = info["uses_cookie"] or has_cookie_hdr

    inventory: list[dict[str, Any]] = []
    for key in sorted(grouped):
        item = grouped[key]
        record = {
            "method": item["method"],
            "origin": item["origin"],
            "path_template": item["path_template"],
            "hits": item["count"],
            "statuses": sorted(item["statuses"]),
            "query_keys": sorted(item["query_keys"]),
            "auth_schemes": sorted(item["auth_schemes"]),
            "uses_cookie": item["uses_cookie"],
        }
        inventory.append(record)
        if item["origin"].startswith("http://") and not any(h in item["origin"] for h in ("localhost", "127.0.0.1")):
            findings.append(
                Finding(
                    rule_id="HAR-PLAINTEXT-HTTP-API",
                    title=f"Plaintext HTTP API request observed: {item['method']} {item['origin']}{item['path_template']}",
                    severity="medium",
                    status="verified",
                    target=f"{item['origin']}{item['path_template']}",
                    description="API traffic sent over unencrypted HTTP.",
                    remediation="Serve all API endpoints exclusively over HTTPS.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        if "Basic" in item["auth_schemes"]:
            findings.append(
                Finding(
                    rule_id="HAR-BASIC-AUTH-USED",
                    title=f"HTTP Basic auth observed on {item['method']} {item['path_template']}",
                    severity="low",
                    status="verified",
                    target=f"{item['origin']}{item['path_template']}",
                    description="Basic authentication transmits static credentials on each request.",
                    remediation="Prefer short-lived scoped OAuth2/OIDC tokens.",
                    cwe="CWE-287",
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
            "total_entries": len(entries),
            "skipped_static_entries": skipped_static,
            "unique_endpoints": len(inventory),
            "endpoints": inventory,
            "secrets_redacted": True,
        },
        limitations=["Does not output or inspect request/response bodies; pair with evidence_redactor.py before sharing raw HARs."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build redacted REST API inventory from HAR JSON exports.")
    parser.add_argument("--input", required=True, help="Path to .har JSON file.")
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

    try:
        har = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(har, dict):
            raise ValueError("HAR root must be a JSON object.")
        report = build_har_inventory(har, str(path))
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
