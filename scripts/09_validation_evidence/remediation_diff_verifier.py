#!/usr/bin/env python3
"""Compare pre-fix vs post-fix security reports to track remediation progress.

Categorizes findings into `resolved`, `still_open`, `new_or_regressed`, and
`severity_changed`, and computes exact fix-rate percentage.

Usage example:
    python3 scripts/09_validation_evidence/remediation_diff_verifier.py \
        --before pre_fix.json --after post_fix.json --format json

Limitations & false-positive notes:
- Matches findings via `(rule_id, cwe, normalized_target)`; use
  `--strip-line-numbers` if edits shifted line numbers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "remediation_diff_verifier"
TOOL_VERSION = "0.1.0"
LINE_RE = re.compile(r":\d+$")


def _fp(item: dict[str, Any], strip_lines: bool) -> str:
    tgt = str(item.get("target", "")).strip().lower().rstrip("/")
    if strip_lines and not tgt.startswith(("http://", "https://")):
        tgt = LINE_RE.sub("", tgt)
    key = "|".join([str(item.get("rule_id", "")).upper(), str(item.get("cwe") or "").upper(), tgt])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _load(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return [x for x in data["findings"] if isinstance(x, dict)]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    raise ValueError(f"{path} must contain a 'findings' array or be a list.")


def diff_remediation(before: list[dict[str, Any]], after: list[dict[str, Any]], *, strip_lines: bool = False) -> dict[str, Any]:
    b_map = {_fp(x, strip_lines): x for x in before}
    a_map = {_fp(x, strip_lines): x for x in after}

    resolved = [b_map[k] for k in sorted(set(b_map) - set(a_map))]
    new_items = [a_map[k] for k in sorted(set(a_map) - set(b_map))]
    still_open = []
    sev_changed = []

    for k in sorted(set(b_map) & set(a_map)):
        old_f, new_f = b_map[k], a_map[k]
        still_open.append(new_f)
        os_ = str(old_f.get("severity", "info")).lower()
        ns_ = str(new_f.get("severity", "info")).lower()
        if os_ != ns_:
            sev_changed.append({"rule_id": new_f.get("rule_id"), "target": new_f.get("target"), "before": os_, "after": ns_})

    fix_rate = round((len(resolved) / len(b_map)) * 100.0, 2) if b_map else 100.0
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": utc_now_iso(),
        "counts": {
            "before_total": len(b_map),
            "after_total": len(a_map),
            "resolved": len(resolved),
            "still_open": len(still_open),
            "new_or_regressed": len(new_items),
            "severity_changed": len(sev_changed),
        },
        "fix_rate_percent": fix_rate,
        "resolved": resolved,
        "still_open": still_open,
        "new_or_regressed": new_items,
        "severity_changed": sev_changed,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify remediation progress between pre-fix and post-fix reports.")
    parser.add_argument("--before", required=True, help="Pre-fix JSON report.")
    parser.add_argument("--after", required=True, help="Post-fix JSON report.")
    parser.add_argument("--strip-line-numbers", action="store_true")
    parser.add_argument("--fail-if-open", action="store_true", help="Exit 1 if any findings remain open or regressed.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="Optional output file path.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    bp, ap = Path(args.before), Path(args.after)
    if not bp.is_file() or not ap.is_file():
        logger.error("Before or after report file not found.")
        return EXIT_INPUT_ERROR

    try:
        payload = diff_remediation(_load(bp), _load(ap), strip_lines=args.strip_line_numbers)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input report: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        c = payload["counts"]
        rendered = (
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}\n"
            f"Before={c['before_total']} After={c['after_total']} Resolved={c['resolved']} "
            f"StillOpen={c['still_open']} New={c['new_or_regressed']} FixRate={payload['fix_rate_percent']}%\n"
        )

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)

    if args.fail_if_open and (payload["counts"]["still_open"] > 0 or payload["counts"]["new_or_regressed"] > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
