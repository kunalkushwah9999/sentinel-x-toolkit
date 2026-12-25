#!/usr/bin/env python3
"""Offline analyzer for Hugging Face `CIRCL/vulnerability-cwe-patch`-format JSON/JSONL datasets.

Zero `torch`/`transformers`/`datasets` dependency! Reads locally exported JSON/JSONL records
matching the `CIRCL/vulnerability-cwe-patch` schema (`id`, `description`, `cwe`, `patches: [{url, patch_text_b64}]`),
safely decodes Base64 unified diffs with size caps, extracts modified file paths, counts added/removed
lines, and summarizes top CWE remediation themes to aid AppSec code-review pattern building!

Usage example:
    python3 scripts/13_web_api_elite/hf_cwe_patch_diff_analyzer.py \
        --input cwe_patches.jsonl --cwe CWE-862 --format json

Limitations & false-positive notes:
- Analyzes local exported JSON/JSONL files only; never downloads datasets from the network or
  executes patch contents.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from collections import Counter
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
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "hf_cwe_patch_diff_analyzer"
TOOL_VERSION = "0.1.0"
MAX_PATCH_BYTES = 200_000


def _summarize_patch_b64(b64_text: str) -> dict[str, Any]:
    cleaned = "".join(b64_text.split())
    if len(cleaned) > MAX_PATCH_BYTES * 2:
        return {"skipped_large": True, "files": [], "added": 0, "removed": 0}
    try:
        diff_txt = base64.b64decode(cleaned, validate=False)[:MAX_PATCH_BYTES].decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return {"invalid_base64": True, "files": [], "added": 0, "removed": 0}
    files: list[str] = []
    added = removed = 0
    for ln in diff_txt.splitlines():
        if ln.startswith("+++ b/"):
            files.append(ln[6:].strip())
        elif ln.startswith("+") and not ln.startswith("+++"):
            added += 1
        elif ln.startswith("-") and not ln.startswith("---"):
            removed += 1
    return {"files": sorted(set(files))[:25], "added": added, "removed": removed}


def analyze_records(records: list[dict[str, Any]], filter_cwe: set[str] | None, target: str) -> ToolReport:
    started = utc_now_iso()
    cwe_counts: Counter[str] = Counter()
    ext_counts: Counter[str] = Counter()
    analyzed: list[dict[str, Any]] = []

    for rec in records:
        if not isinstance(rec, dict):
            continue
        cwes_raw = rec.get("cwe") or []
        cwes = [str(c).upper() for c in ([cwes_raw] if isinstance(cwes_raw, str) else cwes_raw) if str(c).strip()]
        if filter_cwe and not (set(cwes) & filter_cwe):
            continue
        for c in cwes:
            cwe_counts[c] += 1
        patch_files: list[str] = []
        tot_add = tot_rem = 0
        for p in rec.get("patches") or []:
            if isinstance(p, dict) and p.get("patch_text_b64"):
                info = _summarize_patch_b64(str(p["patch_text_b64"]))
                patch_files.extend(info["files"])
                tot_add += info["added"]
                tot_rem += info["removed"]
        for fn in set(patch_files):
            ext = Path(fn).suffix.lower() or "<none>"
            ext_counts[ext] += 1
        analyzed.append({
            "id": rec.get("id", "unknown"),
            "cwe": cwes,
            "patch_count": len(rec.get("patches") or []),
            "files_touched": sorted(set(patch_files))[:15],
            "lines_added": tot_add,
            "lines_removed": tot_rem,
        })

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-dataset",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={
            "records_total": len(records),
            "records_matched": len(analyzed),
            "top_cwes": dict(cwe_counts.most_common(15)),
            "top_patched_extensions": dict(ext_counts.most_common(15)),
            "summaries": analyzed[:50],
        },
        limitations=["Pure stdlib analyzer for CIRCL/vulnerability-cwe-patch schema exports; zero ML dependencies or remote downloads."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze local CIRCL/vulnerability-cwe-patch JSON/JSONL exports offline.")
    parser.add_argument("--input", required=True, help="Local JSON or JSONL export file.")
    parser.add_argument("--cwe", action="append", default=[], help="Optional CWE filter (e.g., CWE-862).")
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
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(text)
            records = data if isinstance(data, list) else data.get("rows", [data])
        else:
            records = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        filt = {c.strip().upper() for c in args.cwe if c.strip()} or None
        report = analyze_records(records, filt, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON/JSONL: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
