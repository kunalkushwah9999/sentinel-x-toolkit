#!/usr/bin/env python3
"""Normalize mixed-timezone security log timestamps to sorted UTC ISO-8601 JSONL offline.

Supports JSONL (`timestamp`/`ts`/`time` field), ISO-8601 with offsets (`+05:30`, `Z`),
Unix epoch seconds/milliseconds, and RFC 2822 / HTTP-date timestamps!

Usage example:
    python3 scripts/11_utilities/log_timestamp_normalizer.py --input mixed.jsonl --output sorted_utc.jsonl

Limitations & false-positive notes:
- Naive timestamps lacking explicit timezone are assumed UTC (`timestamp_assumed_utc: true`).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import EXIT_INPUT_ERROR, EXIT_OK, EXIT_RUNTIME_ERROR, atomic_write_text, configure_logging

TOOL_NAME = "log_timestamp_normalizer"
TS_KEYS = ("timestamp", "ts", "time", "datetime", "@timestamp", "created_at")


def _parse_ts(val: Any) -> tuple[datetime | None, bool]:
    assumed_utc = False
    if isinstance(val, (int, float)):
        sec = float(val) / 1000.0 if val > 1e12 else float(val)
        return datetime.fromtimestamp(sec, tz=timezone.utc), False
    s = str(val or "").strip()
    if not s:
        return None, False
    if s.isdigit():
        num = float(s)
        sec = num / 1000.0 if num > 1e12 else num
        return datetime.fromtimestamp(sec, tz=timezone.utc), False
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
            assumed_utc = True
        return dt.astimezone(timezone.utc), assumed_utc
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
            assumed_utc = True
        return dt.astimezone(timezone.utc), assumed_utc
    except (TypeError, ValueError):
        return None, False


def normalize_jsonl(lines: list[str]) -> list[dict[str, Any]]:
    records: list[tuple[str, dict[str, Any]]] = []
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s:
            continue
        obj = json.loads(s)
        if not isinstance(obj, dict):
            continue
        ts_key = next((k for k in TS_KEYS if k in obj), None)
        dt, assumed = _parse_ts(obj.get(ts_key)) if ts_key else (None, False)
        out = dict(obj)
        out["timestamp_utc"] = dt.isoformat() if dt else None
        out["timestamp_assumed_utc"] = assumed
        out["_line"] = idx
        records.append((dt.isoformat() if dt else "9999-99-99", out))
    records.sort(key=lambda x: (x[0], x[1]["_line"]))
    cleaned = []
    for _, rec in records:
        rec.pop("_line", None)
        cleaned.append(rec)
    return cleaned


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Normalize mixed-timezone JSONL logs to sorted UTC ISO-8601.")
    parser.add_argument("--input", required=True, help="Input JSONL file.")
    parser.add_argument("--output", help="Optional output JSONL path (default: stdout).")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input JSONL not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        rows = normalize_jsonl(path.read_text(encoding="utf-8").splitlines())
        rendered = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else "")
        if args.output:
            atomic_write_text(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return EXIT_OK
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSONL: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
