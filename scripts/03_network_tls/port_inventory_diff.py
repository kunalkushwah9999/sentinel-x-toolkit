#!/usr/bin/env python3
"""Diff two exported service/port inventories offline to flag newly exposed ports and services.

Supports JSON arrays (`[{"host": "a", "port": 443, "proto": "tcp", "service": "https"}]`)
or CSV (`host,port,proto,service`). Flags high-risk newly exposed admin/DB ports (`22`, `23`,
`3389`, `3306`, `5432`, `6379`, `27017`, `9200`, `2375`, `6443`) as `high`!

Usage example:
    python3 scripts/03_network_tls/port_inventory_diff.py \
        --baseline old_ports.csv --current new_ports.csv --format json --fail-on-findings

Limitations & false-positive notes:
- Purely offline diff of exported inventories; zero port scanning performed.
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
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "port_inventory_diff"
TOOL_VERSION = "0.1.0"
SENSITIVE_PORTS = {21, 22, 23, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017}


def _load_inventory(path: Path) -> dict[tuple[str, int, str], str]:
    text = path.read_text(encoding="utf-8")
    out: dict[tuple[str, int, str], str] = {}
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        rows = data if isinstance(data, list) else (data.get("services") or data.get("ports") or [])
    else:
        rows = list(csv.DictReader(io.StringIO(text)))
    for r in rows:
        if not isinstance(r, dict):
            continue
        host = str(r.get("host") or r.get("ip") or "").strip().lower()
        raw_p = r.get("port")
        if not host or raw_p is None or str(raw_p).strip() == "":
            continue
        proto = str(r.get("proto") or r.get("protocol") or "tcp").strip().lower()
        svc = str(r.get("service") or "").strip()
        out[(host, int(raw_p), proto)] = svc
    return out


def diff_inventories(old: dict[tuple[str, int, str], str], new: dict[tuple[str, int, str], str], target: str) -> ToolReport:
    started = utc_now_iso()
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    findings: list[Finding] = []

    for host, port, proto in added:
        svc = new[(host, port, proto)]
        is_sens = port in SENSITIVE_PORTS
        findings.append(
            Finding(
                rule_id="PORT-DIFF-SENSITIVE-EXPOSED" if is_sens else "PORT-DIFF-NEW-EXPOSURE",
                title=f"Newly exposed {'admin/DB ' if is_sens else ''}port {port}/{proto} on {host}",
                severity="high" if is_sens else "low",
                status="verified",
                target=f"{host}:{port}/{proto}",
                description=f"Port {port}/{proto} ({svc or 'unknown'}) appeared in current snapshot but was absent from baseline.",
                remediation="Verify exposure is approved; restrict admin/DB ports behind VPN or strict firewall allowlists.",
                cwe="CWE-284",
                confidence="high",
                evidence={"host": host, "port": port, "proto": proto, "service": svc},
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
        metadata={"baseline_count": len(old), "current_count": len(new), "added_count": len(added), "removed_count": len(removed)},
        limitations=["Compares exported inventory snapshots only; zero active network probes performed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff two exported service/port inventories offline.")
    parser.add_argument("--baseline", required=True, help="Older CSV/JSON port inventory.")
    parser.add_argument("--current", required=True, help="Newer CSV/JSON port inventory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bp, cp = Path(args.baseline), Path(args.current)
    if not bp.is_file() or not cp.is_file():
        logger.error("Both --baseline and --current must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = diff_inventories(_load_inventory(bp), _load_inventory(cp), f"{bp.name} -> {cp.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
