#!/usr/bin/env python3
"""Cluster endpoints from Burp XML, HAR, or URL lists by normalizing dynamic path IDs.

Collapses concrete REST paths into canonical templates:
- `/api/users/1042/invoices/9f1c2e3a-4b5c-4d6e-8f9a-0b1c2d3e4f5a`
  → `/api/users/{int}/invoices/{uuid}`
- `/docs/65f1a2b3c4d5e6f708192a3b` → `/docs/{hex24}`

Highlights high-value **BOLA/IDOR review candidates** (`{int}`/`{uuid}`/`{hex24}` paths),
strips all query parameter values, and flags parallel version endpoints (`/v1/` vs `/v2/`)!

Usage example:
    python3 scripts/13_web_api_elite/burp_sitemap_endpoint_clusterer.py --input traffic.har --format json

Limitations & false-positive notes:
- Offline clustering only; never sends requests or enumerates object IDs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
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

TOOL_NAME = "burp_sitemap_endpoint_clusterer"
TOOL_VERSION = "0.1.0"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX24_RE = re.compile(r"^[0-9a-f]{24}$", re.I)
HEX32_RE = re.compile(r"^[0-9a-f]{32,}$", re.I)
INT_RE = re.compile(r"^\d+$")
VER_RE = re.compile(r"/(v\d+)(?=/|$)", re.I)


def normalize_path(path: str) -> tuple[str, list[str]]:
    segs = path.split("/")
    out: list[str] = []
    id_types: list[str] = []
    for seg in segs:
        if not seg:
            out.append("")
        elif INT_RE.match(seg):
            out.append("{int}")
            id_types.append("int")
        elif UUID_RE.match(seg):
            out.append("{uuid}")
            id_types.append("uuid")
        elif HEX24_RE.match(seg):
            out.append("{hex24}")
            id_types.append("hex24")
        elif HEX32_RE.match(seg):
            out.append("{hex}")
            id_types.append("hex")
        else:
            out.append(seg)
    return "/".join(out) or "/", id_types


def _load_entries(path: Path) -> list[tuple[str, str]]:
    suf = path.suffix.lower()
    if suf == ".xml":
        from defusedxml import ElementTree as SafeET

        root = SafeET.parse(str(path)).getroot()
        return [((it.findtext("method") or "GET").upper(), (it.findtext("url") or "").strip()) for it in root.findall("item")]
    if suf in {".har", ".json"}:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance((data.get("log") or {}).get("entries"), list):
            return [(str((e.get("request") or {}).get("method", "GET")).upper(), str((e.get("request") or {}).get("url", ""))) for e in data["log"]["entries"] if isinstance(e, dict)]
        if isinstance(data, list):
            return [("GET", str(x)) for x in data]
        raise ValueError("Unsupported JSON/HAR structure.")
    return [("GET", ln.strip()) for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.strip().startswith("#")]


def cluster_endpoints(items: list[tuple[str, str]], target: str) -> ToolReport:
    started = utc_now_iso()
    clusters: dict[tuple[str, str, str], dict[str, Any]] = {}
    ver_map: dict[str, set[str]] = defaultdict(set)

    for method, raw_url in items:
        p = urlparse(raw_url)
        host = (p.hostname or "").lower()
        norm_p, id_types = normalize_path(p.path or "/")
        key = (host, method, norm_p)
        c = clusters.setdefault(key, {"host": host, "method": method, "template": norm_p, "count": 0, "id_types": sorted(set(id_types))})
        c["count"] += 1
        vm = VER_RE.search(norm_p)
        if vm:
            ver_map[VER_RE.sub("/{ver}", f"{host}{norm_p}")].add(vm.group(1).lower())

    findings: list[Finding] = []
    for c in sorted(clusters.values(), key=lambda x: (x["host"], x["template"], x["method"])):
        if "int" in c["id_types"]:
            findings.append(Finding("CLUSTER-BOLA-INT-ID", f"Sequential-style integer path ID template: {c['method']} {c['template']}", "medium", "potential", f"{c['host']}{c['template']}", "Integer path IDs are prime candidates for authorized BOLA/IDOR ownership verification (values stripped).", "Verify server enforces object ownership checks using two authorized synthetic test accounts.", "CWE-639", "medium", evidence={"hits": c["count"], "id_types": c["id_types"]}))

    for canon, vers in sorted(ver_map.items()):
        if len(vers) > 1:
            findings.append(Finding("CLUSTER-PARALLEL-VERSIONS", f"Parallel API versions observed for '{canon}': {sorted(vers)}", "low", "potential", canon, "Verify older API versions enforce equivalent auth/rate-limit/validation controls (API9:2023).", "Audit parity across versions and sunset deprecated ones.", "CWE-1059", "high", evidence={"versions": sorted(vers)}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-clustering",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "raw_entries": len(items),
            "unique_clusters": len(clusters),
            "clusters": sorted(clusters.values(), key=lambda x: (x["host"], x["template"], x["method"])),
            "values_redacted": True,
        },
        limitations=["Offline path-template clustering only; zero IDs or query values are emitted."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Cluster Burp XML/HAR/URL endpoints by normalized dynamic path IDs.")
    parser.add_argument("--input", required=True, help="Burp XML, HAR, JSON list, or TXT URL file.")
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
        report = cluster_endpoints(_load_entries(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except Exception as exc:
        logger.error("Clustering failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
