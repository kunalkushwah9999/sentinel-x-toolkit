#!/usr/bin/env python3
"""Normalize, deduplicate, and scope-classify asset inventories offline.

Usage example:
    python3 scripts/01_passive_recon/asset_scope_inventory.py \
        --input assets.txt --scope examples/scope.example.json --format json

Limitations & false-positive notes:
- Operates strictly offline; DNS resolution is intentionally disabled to avoid
  unintended network traffic or scope expansion.
- Hostnames that resolve to internal/in-scope IPs cannot be matched by IP
  unless the IP is explicitly provided in the input inventory.
- Presence of an asset in a scope file does not prove written authorization.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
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

TOOL_NAME = "asset_scope_inventory"
TOOL_VERSION = "0.1.0"


def classify_asset(raw: str) -> dict[str, Any] | None:
    """Normalize a single asset line (URL, IP, CIDR, or hostname)."""
    token = raw.strip()
    if not token or token.startswith("#"):
        return None

    if "://" in token:
        parsed = urlparse(token)
        if not parsed.hostname:
            return {"raw": token, "type": "invalid", "normalized": token.lower()}
        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80 if parsed.scheme.lower() == "http" else None)
        return {
            "raw": token,
            "type": "url",
            "host": host,
            "scheme": parsed.scheme.lower(),
            "port": port,
            "path": parsed.path or "/",
            "normalized": f"{parsed.scheme.lower()}://{host}" + (f":{port}" if port else "") + (parsed.path or "/"),
        }

    try:
        ip_obj = ipaddress.ip_address(token)
        return {
            "raw": token,
            "type": "ip",
            "host": str(ip_obj),
            "normalized": str(ip_obj),
            "is_private": ip_obj.is_private,
            "is_loopback": ip_obj.is_loopback,
        }
    except ValueError:
        pass

    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
            return {
                "raw": token,
                "type": "cidr",
                "host": str(net),
                "normalized": str(net),
                "address_count": net.num_addresses,
            }
        except ValueError:
            return {"raw": token, "type": "invalid", "normalized": token.lower()}

    host = token.lower().rstrip(".")
    if " " in host or any(ch in host for ch in (",", ";", "\t")):
        return {"raw": token, "type": "invalid", "normalized": host}
    return {"raw": token, "type": "domain", "host": host, "normalized": host}


def load_raw_assets(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".csv":
        rows: list[str] = []
        reader = csv.reader(text.splitlines())
        for idx, row in enumerate(reader):
            if not row:
                continue
            cell = row[0].strip()
            if idx == 0 and cell.lower() in {"asset", "host", "domain", "url", "target", "ip"}:
                continue
            rows.append(cell)
        return rows
    return text.splitlines()


def analyze_inventory(raw_items: list[str], scope: ScopeConfig | None, target_label: str) -> ToolReport:
    started = utc_now_iso()
    seen: set[str] = set()
    unique_assets: list[dict[str, Any]] = []
    in_scope_assets: list[dict[str, Any]] = []
    out_of_scope_assets: list[dict[str, Any]] = []
    invalid_assets: list[str] = []
    duplicate_count = 0
    findings: list[Finding] = []

    for raw in raw_items:
        item = classify_asset(raw)
        if item is None:
            continue
        norm = item["normalized"]
        if norm in seen:
            duplicate_count += 1
            continue
        seen.add(norm)

        if item["type"] == "invalid":
            invalid_assets.append(item["raw"])
            findings.append(
                Finding(
                    rule_id="RECON-INV-INVALID",
                    title="Malformed asset entry in inventory",
                    severity="info",
                    status="verified",
                    target=item["raw"],
                    description=f"Entry {item['raw']!r} could not be parsed as URL, IP, CIDR, or domain.",
                    remediation="Remove or correct the malformed entry before running assessments.",
                    confidence="high",
                    false_positive_notes="Custom internal identifiers or headers without CSV header detection may appear here.",
                )
            )
            continue

        if scope is not None:
            if item["type"] == "url":
                ok, reason = scope.is_url_in_scope(item["raw"])
            elif item["type"] in {"domain", "ip"}:
                ok, reason = scope.is_host_in_scope(item["host"])
            else:
                ok, reason = False, "cidr_not_auto_approved_expand_manually"
            item["in_scope"] = ok
            item["scope_reason"] = reason
            if ok:
                in_scope_assets.append(item)
            else:
                out_of_scope_assets.append(item)
                findings.append(
                    Finding(
                        rule_id="RECON-INV-OUT-OF-SCOPE",
                        title="Asset falls outside configured scope",
                        severity="low",
                        status="verified",
                        target=norm,
                        description=f"Asset excluded from active assessment: {reason}.",
                        remediation="Keep this asset excluded unless explicit written authorization is granted.",
                        confidence="high",
                        evidence={"asset_type": item["type"], "reason": reason},
                        false_positive_notes="CIDR entries are never auto-expanded; review individual IPs manually.",
                    )
                )

        unique_assets.append(item)

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target_label,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "total_unique": len(unique_assets),
            "duplicates_removed": duplicate_count,
            "invalid_entries": len(invalid_assets),
            "in_scope_count": len(in_scope_assets) if scope else None,
            "out_of_scope_count": len(out_of_scope_assets) if scope else None,
            "assets": unique_assets,
        },
        limitations=[
            "Offline normalization only; no DNS lookups or external discovery performed.",
            "CNAME/alias chains pointing to out-of-scope hosts are not resolved.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Normalize, deduplicate, and scope-classify asset inventories offline."
    )
    parser.add_argument("--input", required=True, help="Path to TXT or CSV asset list.")
    parser.add_argument("--scope", help="Optional path to central scope JSON policy.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    input_path = Path(args.input)
    if not input_path.is_file():
        logger.error("Input file not found: %s", input_path)
        return EXIT_INPUT_ERROR

    scope: ScopeConfig | None = None
    if args.scope:
        try:
            scope = ScopeConfig.from_file(args.scope)
        except ScopeConfigError as exc:
            logger.error("Invalid scope config: %s", exc)
            return EXIT_INPUT_ERROR

    try:
        raw_items = load_raw_assets(input_path)
        report = analyze_inventory(raw_items, scope, str(input_path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
