#!/usr/bin/env python3
"""Offline JS source-map (.map) exposure, hidden route & redacted secret auditor (CWE-540).

Inspects local `.js.map` / `.map` build artifacts (zero network!):
- Flags embedded `sourcesContent` disclosing original unminified application source code
- Inventories referenced internal source paths (e.g., `src/admin/`, `.env`)
- Extracts hidden `/api/...` route paths referenced inside `sourcesContent`
- Counts potential secret-like assignments (STRICTLY redacted — zero secret values emitted!)

Usage example:
    python3 scripts/13_web_api_elite/source_map_secret_and_route_auditor.py --input ./dist --format json

Limitations & false-positive notes:
- Source maps are safe if restricted strictly to internal error-tracking systems (e.g., Sentry)
  and excluded from public CDN serving.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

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

TOOL_NAME = "source_map_secret_and_route_auditor"
TOOL_VERSION = "0.1.0"
API_ROUTE_RE = re.compile(r"""['"](/api/[A-Za-z0-9_./{}:-]+)['"]""")
SECRET_HINT_RE = re.compile(r"""(?:api_?key|secret|client_?secret|private_?key|access_?token)\s*[:=]\s*['"][A-Za-z0-9._~+/=-]{12,}['"]""", re.I)


def inspect_map(map_path: Path) -> tuple[list[Finding], dict[str, object]]:
    data = json.loads(map_path.read_text(encoding="utf-8", errors="ignore"))
    if not isinstance(data, dict) or "mappings" not in data:
        raise ValueError(f"Not a valid source-map JSON: {map_path}")
    sources = [str(s) for s in (data.get("sources") or [])]
    contents = [str(c) for c in (data.get("sourcesContent") or []) if isinstance(c, str)]
    findings: list[Finding] = []
    if contents:
        findings.append(Finding("SRCMAP-SOURCES-CONTENT-EMBEDDED", f"Source map embeds original source ({len(contents)} file(s))", "medium", "verified", map_path.name, "Shipping `.map` files with `sourcesContent` publicly exposes full unminified frontend source code (CWE-540).", "Strip `.map` files from public web artifacts or upload privately to error-tracking only.", "CWE-540", "high", evidence={"sources_count": len(sources), "embedded_count": len(contents)}))
    routes: set[str] = set()
    secret_hits = 0
    for c in contents:
        routes.update(API_ROUTE_RE.findall(c))
        secret_hits += len(SECRET_HINT_RE.findall(c))
    admin_routes = sorted(r for r in routes if any(k in r.lower() for k in ("admin", "internal", "debug", "impersonat")))
    if admin_routes:
        findings.append(Finding("SRCMAP-HIDDEN-PRIVILEGED-ROUTES", f"Embedded source references {len(admin_routes)} privileged API route(s)", "low", "verified", map_path.name, "Privileged frontend route discovery aids authz/BFLA review.", "Verify all privileged routes enforce server-side authorization.", "CWE-200", "high", evidence={"sample_routes": admin_routes[:15]}))
    if secret_hits:
        findings.append(Finding("SRCMAP-SECRET-CANDIDATES", f"Embedded source contains {secret_hits} potential hardcoded secret assignment(s) (redacted)", "high", "potential", map_path.name, "Hardcoded credentials in frontend source maps are publicly extractable if maps are served.", "Rotate any real credentials and move secrets strictly server-side.", "CWE-798", "medium", evidence={"hit_count": secret_hits, "value_redacted": True}))
    return findings, {"sources_count": len(sources), "embedded_count": len(contents), "discovered_api_routes": sorted(routes)[:50], "values_redacted": True}


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else sorted(target_path.rglob("*.map"))
    findings: list[Finding] = []
    meta_list: list[dict[str, object]] = []
    errors: list[str] = []
    for fp in files:
        try:
            fs, meta = inspect_map(fp)
            findings.extend(fs)
            meta_list.append({"file": fp.name, **meta})
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            errors.append(f"{fp.name}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-sourcemap", str(target_path), started, utc_now_iso(), findings, {"maps_scanned": len(files), "details": meta_list, "values_redacted": True}, ["Offline .map file analysis only; raw secret values are never emitted."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect local JS .map source maps for embedded source, routes, and secrets (redacted).")
    parser.add_argument("--input", required=True, help="Source-map .map file or directory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
