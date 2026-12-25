#!/usr/bin/env python3
"""Classify exported dependency license inventories (JSON/CSV) against allow/deny policies.

Supports CycloneDX JSON (`components[].licenses[]`), SPDX JSON (`packages[].licenseDeclared`),
generic JSON arrays (`[{"name": ..., "license": ...}]`), and CSV (`name,version,license`).

Usage example:
    python3 scripts/08_source_deps_secrets/license_compliance_scanner.py \
        --input inventory.json --policy policy.json --format json

Limitations & false-positive notes:
- Automated license matching is informational triage only; always confirm complex SPDX
  compound expressions (`MIT OR GPL-3.0`) with legal review.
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

TOOL_NAME = "license_compliance_scanner"
TOOL_VERSION = "0.1.0"

DEFAULT_ALLOW = {"MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC", "PSF-2.0", "MPL-2.0", "CC0-1.0", "UNLICENSE", "0BSD"}
DEFAULT_DENY = {"GPL-2.0", "GPL-2.0-ONLY", "GPL-3.0", "GPL-3.0-ONLY", "AGPL-3.0", "AGPL-3.0-ONLY", "SSPL-1.0", "UNLICENSED"}


def _load_components(path: Path) -> list[tuple[str, str]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".csv":
        return [(f"{r.get('name', 'unknown')}@{r.get('version', '')}".rstrip("@"), str(r.get("license", "")).strip()) for r in csv.DictReader(io.StringIO(text))]
    data = json.loads(text)
    out: list[tuple[str, str]] = []
    if isinstance(data, dict) and isinstance(data.get("components"), list):
        for c in data["components"]:
            name = f"{c.get('name', 'unknown')}@{c.get('version', '')}".rstrip("@")
            lics = [str((l.get("license") or {}).get("id") or (l.get("license") or {}).get("name") or l.get("expression") or "") for l in (c.get("licenses") or []) if isinstance(l, dict)]
            out.append((name, " OR ".join(x for x in lics if x)))
    elif isinstance(data, dict) and isinstance(data.get("packages"), list):
        for p in data["packages"]:
            name = f"{p.get('name', 'unknown')}@{p.get('versionInfo', '')}".rstrip("@")
            out.append((name, str(p.get("licenseDeclared") or p.get("licenseConcluded") or "").strip()))
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                name = f"{item.get('name', 'unknown')}@{item.get('version', '')}".rstrip("@")
                out.append((name, str(item.get("license", "")).strip()))
    else:
        raise ValueError("Unsupported license inventory JSON format.")
    return out


def scan_licenses(items: list[tuple[str, str]], allow: set[str], deny: set[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    stats = {"allowed": 0, "denied": 0, "unknown": 0, "review": 0}

    for pkg, raw_lic in items:
        lic = raw_lic.strip().upper()
        if not lic or lic in {"NOASSERTION", "NONE", "UNKNOWN"}:
            stats["unknown"] += 1
            findings.append(Finding("LIC-UNKNOWN", f"Package '{pkg}' has unknown/missing license", "low", "verified", pkg, "Missing license metadata requires manual inspection before redistribution.", "Verify upstream LICENSE file.", "CWE-1104", "high"))
        elif lic in deny or any(lic.startswith(d.split("-")[0] + "-") and d in lic for d in deny):
            stats["denied"] += 1
            findings.append(Finding("LIC-DENIED", f"Package '{pkg}' uses denied/restricted license '{raw_lic}'", "high", "verified", pkg, "License violates configured allow/deny compliance policy.", "Seek legal review or replace with a permissively licensed package.", "CWE-1104", "high", evidence={"license": raw_lic}))
        elif lic in allow:
            stats["allowed"] += 1
        else:
            stats["review"] += 1
            findings.append(Finding("LIC-NEEDS-REVIEW", f"Package '{pkg}' uses non-allowlisted license '{raw_lic}'", "low", "potential", pkg, "License is neither explicitly allowed nor denied in policy.", "Review terms and add to policy allow/deny list.", "CWE-1104", "high", evidence={"license": raw_lic}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"components_scanned": len(items), **stats},
        limitations=["Compound SPDX expressions (AND/OR/WITH) should be reviewed manually by legal counsel."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Classify dependency licenses against allow/deny policy offline.")
    parser.add_argument("--input", required=True, help="CycloneDX JSON, SPDX JSON, generic JSON, or CSV.")
    parser.add_argument("--policy", help="Optional JSON policy with 'allow' and 'deny' arrays.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        allow, deny = set(DEFAULT_ALLOW), set(DEFAULT_DENY)
        if args.policy:
            pol = json.loads(Path(args.policy).read_text(encoding="utf-8"))
            if "allow" in pol:
                allow = {str(x).upper() for x in pol["allow"]}
            if "deny" in pol:
                deny = {str(x).upper() for x in pol["deny"]}
        report = scan_licenses(_load_components(path), allow, deny, str(path))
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
