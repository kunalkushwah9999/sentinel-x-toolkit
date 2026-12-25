#!/usr/bin/env python3
"""Diff two passive asset snapshots to identify newly observed and removed hostnames.

Supports plain-text hostname/URL lists (one per line), JSON arrays/objects (including
SENTINEL-X `asset_scope_inventory` / `http_archive_asset_miner` / `ct_log_export_parser`
reports), and CSV files with a `host`/`hostname`/`domain`/`url` column.

Usage example:
    python3 scripts/01_passive_recon/subdomain_exposure_diff.py \
        --baseline old_assets.json --current new_assets.json --scope scope.json --format json

Limitations & false-positive notes:
- Passive comparison only; newly observed hostnames are never probed or resolved.
- Temporary CDN/ephemeral preview domains can appear as churn between snapshots.
"""

from __future__ import annotations

import argparse
import csv
import io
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

TOOL_NAME = "subdomain_exposure_diff"
TOOL_VERSION = "0.1.0"

HOST_KEYS = ("host", "hostname", "domain", "fqdn", "name", "url", "value", "common_name")
HIGH_RISK_LABELS = ("admin", "staging", "stage", "dev", "test", "qa", "uat", "beta", "internal", "debug", "sandbox", "vpn", "git", "jenkins")


def _normalize_host(raw: str) -> str | None:
    text = raw.strip().lower()
    if not text or text.startswith("#"):
        return None
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        # Strip path/port/wildcard prefix cleanly
        host = text.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or " " in host or "." not in host:
        return None
    return host


def _extract_hosts_from_obj(obj: Any) -> set[str]:
    hosts: set[str] = set()
    if isinstance(obj, str):
        for piece in obj.splitlines():
            h = _normalize_host(piece)
            if h:
                hosts.add(h)
    elif isinstance(obj, list):
        for item in obj:
            hosts.update(_extract_hosts_from_obj(item))
    elif isinstance(obj, dict):
        # Support SENTINEL-X reports with metadata.assets or metadata.hostnames
        meta = obj.get("metadata")
        if isinstance(meta, dict):
            for k in ("assets", "hostnames", "domains", "candidates", "in_scope", "out_of_scope"):
                if k in meta:
                    hosts.update(_extract_hosts_from_obj(meta[k]))
            if hosts:
                return hosts
        matched_key = False
        for k in HOST_KEYS:
            if k in obj and isinstance(obj[k], (str, list)):
                hosts.update(_extract_hosts_from_obj(obj[k]))
                matched_key = True
        if not matched_key:
            for k in ("assets", "hosts", "domains", "subdomains", "items", "results"):
                if k in obj:
                    hosts.update(_extract_hosts_from_obj(obj[k]))
    return hosts


def load_snapshot(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(text)
        return _extract_hosts_from_obj(data)
    if suffix == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        hosts: set[str] = set()
        for row in reader:
            for k, v in row.items():
                if k and k.strip().lower() in HOST_KEYS and v:
                    h = _normalize_host(v)
                    if h:
                        hosts.add(h)
        return hosts
    hosts = set()
    for line in text.splitlines():
        h = _normalize_host(line)
        if h:
            hosts.add(h)
    return hosts


def diff_snapshots(
    baseline: set[str],
    current: set[str],
    target: str,
    scope: ScopeConfig | None = None,
) -> ToolReport:
    started = utc_now_iso()
    added = sorted(current - baseline)
    removed = sorted(baseline - current)
    unchanged = sorted(current & baseline)
    findings: list[Finding] = []
    added_records: list[dict[str, Any]] = []

    for host in added:
        in_scope: bool | None = None
        if scope is not None:
            in_scope, _ = scope.is_host_in_scope(host)
        labels = host.split(".")
        sub_tokens: set[str] = set()
        for lbl in labels[:-2]:
            sub_tokens.add(lbl)
            for part in lbl.replace("_", "-").split("-"):
                if part:
                    sub_tokens.add(part)
        risky_tokens = sorted(sub_tokens & set(HIGH_RISK_LABELS)) if len(labels) > 2 else []
        added_records.append({"host": host, "in_scope": in_scope, "risky_labels": risky_tokens})

        if risky_tokens:
            sev = "medium"
            title = f"New sensitive-named hostname observed: '{host}'"
            desc = f"Newly observed hostname contains non-prod/admin labels {risky_tokens}; confirm intentional exposure and auth controls."
        elif in_scope is False:
            sev = "info"
            title = f"New out-of-scope hostname observed: '{host}'"
            desc = "New hostname falls outside the current scope policy and must not be actively tested without approval."
        else:
            sev = "low"
            title = f"New hostname observed: '{host}'"
            desc = "Hostname appeared in the current passive snapshot but was absent from the baseline."

        findings.append(
            Finding(
                rule_id="RECON-NEW-SUBDOMAIN-RISK-LABEL" if risky_tokens else ("RECON-NEW-SUBDOMAIN-OOS" if in_scope is False else "RECON-NEW-SUBDOMAIN"),
                title=title,
                severity=sev,
                status="informational" if in_scope is False else "potential",
                target=host,
                description=desc,
                remediation="Verify DNS ownership, authentication requirements, TLS config, and scope inclusion before any authorized testing.",
                cwe="CWE-200",
                confidence="high" if risky_tokens else "medium",
                evidence={"in_scope": in_scope, "risky_labels": risky_tokens},
                false_positive_notes="May be a benign marketing microsite or short-lived preview deployment.",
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
            "baseline_count": len(baseline),
            "current_count": len(current),
            "added_count": len(added),
            "removed_count": len(removed),
            "unchanged_count": len(unchanged),
            "added_hosts": added_records,
            "removed_hosts": removed,
        },
        limitations=["Compares supplied snapshots only; zero DNS queries or HTTP requests are performed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff two passive asset/subdomain snapshots offline.")
    parser.add_argument("--baseline", required=True, help="Older snapshot file (TXT/JSON/CSV).")
    parser.add_argument("--current", required=True, help="Newer snapshot file (TXT/JSON/CSV).")
    parser.add_argument("--scope", help="Optional scope JSON to label newly observed hosts in/out of scope.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bpath, cpath = Path(args.baseline), Path(args.current)
    if not bpath.is_file() or not cpath.is_file():
        logger.error("Both --baseline and --current must be existing files.")
        return EXIT_INPUT_ERROR
    try:
        scope = ScopeConfig.from_file(args.scope) if args.scope else None
        baseline = load_snapshot(bpath)
        current = load_snapshot(cpath)
        report = diff_snapshots(baseline, current, f"{bpath.name} -> {cpath.name}", scope=scope)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError, ScopeConfigError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
