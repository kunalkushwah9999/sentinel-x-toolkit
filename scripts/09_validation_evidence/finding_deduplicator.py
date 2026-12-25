#!/usr/bin/env python3
"""Normalize and deduplicate security findings across SENTINEL-X JSON and SARIF v2.1.0 reports.

Usage example:
    python3 scripts/09_validation_evidence/finding_deduplicator.py \
        --input report1.json report2.sarif --format json --output deduped.json

Limitations & false-positive notes:
- Deduplication keys rely on `(rule_id/cwe, normalized_target)`; two distinct
  bugs sharing the exact same rule and target string will be collapsed into one
  entry with merged provenance.
- Never upgrades a `potential` finding into `verified` automatically; `verified`
  is preserved only if at least one source report explicitly recorded it as such.
"""

from __future__ import annotations

import argparse
import hashlib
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
    ToolReport,
    add_common_args,
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "finding_deduplicator"
TOOL_VERSION = "0.1.0"

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL_MAP = {"note": "info", "warning": "medium", "error": "high", "none": "info"}


def _norm_target(target: str) -> str:
    return target.strip().lower().rstrip("/")


def _fingerprint(item: dict[str, Any]) -> str:
    key = "|".join(
        [
            str(item.get("rule_id", "")).strip().upper(),
            str(item.get("cwe") or "").strip().upper(),
            _norm_target(str(item.get("target", ""))),
        ]
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def load_findings_from_file(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        if isinstance(data, list):
            return [{**item, "_source": str(path)} for item in data if isinstance(item, dict)]
        raise ValueError(f"Unsupported JSON root in {path}")

    # SARIF v2.1.0 format
    if "runs" in data and isinstance(data["runs"], list):
        out: list[dict[str, Any]] = []
        for run in data["runs"]:
            if not isinstance(run, dict):
                continue
            tool_name = str(((run.get("tool") or {}).get("driver") or {}).get("name", "sarif-tool"))
            for res in run.get("results") or []:
                if not isinstance(res, dict):
                    continue
                locs = res.get("locations") or []
                uri = ""
                line = None
                if locs and isinstance(locs[0], dict):
                    phys = locs[0].get("physicalLocation") or {}
                    uri = str((phys.get("artifactLocation") or {}).get("uri", ""))
                    line = (phys.get("region") or {}).get("startLine")
                target = f"{uri}:{line}" if (uri and line) else (uri or "unknown")
                level = str(res.get("level", "warning")).lower()
                out.append(
                    {
                        "rule_id": str(res.get("ruleId", "SARIF-RULE")),
                        "title": str(((res.get("message") or {}).get("text", "SARIF finding"))[:120]),
                        "severity": SARIF_LEVEL_MAP.get(level, "medium"),
                        "status": "potential",
                        "target": target,
                        "description": str((res.get("message") or {}).get("text", "")),
                        "remediation": "Review finding in source tool output.",
                        "cwe": None,
                        "confidence": "medium",
                        "evidence": {},
                        "false_positive_notes": "",
                        "_source": f"{path}:{tool_name}",
                    }
                )
        return out

    if "findings" in data and isinstance(data["findings"], list):
        src = str(data.get("tool", path.name))
        return [{**item, "_source": f"{path}:{src}"} for item in data["findings"] if isinstance(item, dict)]

    raise ValueError(f"Unrecognized report schema in {path}")


def deduplicate(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    merged: dict[str, dict[str, Any]] = {}
    duplicates = 0

    for raw in items:
        fp = _fingerprint(raw)
        src = str(raw.get("_source", "unknown"))
        if fp not in merged:
            entry = {k: v for k, v in raw.items() if k != "_source"}
            entry["fingerprint"] = fp
            entry["sources"] = [src]
            entry["occurrences"] = 1
            entry["severity"] = str(entry.get("severity", "info")).lower()
            entry["status"] = str(entry.get("status", "potential")).lower()
            merged[fp] = entry
        else:
            duplicates += 1
            existing = merged[fp]
            existing["occurrences"] += 1
            if src not in existing["sources"]:
                existing["sources"].append(src)
            cur_sev = str(existing.get("severity", "info")).lower()
            new_sev = str(raw.get("severity", "info")).lower()
            if SEVERITY_RANK.get(new_sev, 0) > SEVERITY_RANK.get(cur_sev, 0):
                existing["severity"] = new_sev
            if existing.get("status") != "verified" and str(raw.get("status", "")).lower() == "verified":
                existing["status"] = "verified"

    ordered = sorted(
        merged.values(),
        key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["rule_id"], x["target"]),
    )
    return ordered, duplicates


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Deduplicate JSON and SARIF security findings.")
    parser.add_argument("--input", nargs="+", required=True, help="One or more SENTINEL-X JSON or SARIF files.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    started = utc_now_iso()

    all_raw: list[dict[str, Any]] = []
    for item in args.input:
        path = Path(item)
        if not path.is_file():
            logger.error("Report file not found: %s", path)
            return EXIT_INPUT_ERROR
        try:
            all_raw.extend(load_findings_from_file(path))
        except (ValueError, json.JSONDecodeError) as exc:
            logger.error("Failed to parse %s: %s", path, exc)
            return EXIT_INPUT_ERROR
        except OSError as exc:
            logger.error("I/O error reading %s: %s", path, exc)
            return EXIT_RUNTIME_ERROR

    deduped, dup_count = deduplicate(all_raw)
    counts = {sev: 0 for sev in ("info", "low", "medium", "high", "critical")}
    for d in deduped:
        counts[d["severity"]] = counts.get(d["severity"], 0) + 1
    counts["total"] = len(deduped)

    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mode": "passive-offline",
        "started_at": started,
        "finished_at": utc_now_iso(),
        "input_files": args.input,
        "input_finding_count": len(all_raw),
        "unique_finding_count": len(deduped),
        "duplicates_collapsed": dup_count,
        "summary": counts,
        "findings": deduped,
        "limitations": [
            "Fingerprinting collapses findings with identical (rule_id, cwe, normalized_target).",
            "Does not perform live re-validation.",
        ],
    }

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Input findings: {len(all_raw)} | Unique: {len(deduped)} | Collapsed: {dup_count}",
            f"Summary: {counts}",
        ]
        for idx, f in enumerate(deduped, 1):
            lines.append(
                f"  {idx}. [{f['severity'].upper()}][{f['status']}] {f['rule_id']} ({f['occurrences']}x) -> {f['target']}"
            )
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)

    if args.fail_on_findings and any(f["severity"] != "info" for f in deduped):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
