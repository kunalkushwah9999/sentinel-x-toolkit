#!/usr/bin/env python3
"""CI regression gate comparing current findings against an approved baseline JSON.

Exits with code `1` ONLY when net-new findings meet or exceed `--fail-severity`
(default: `low`). Tracks `new`, `resolved`, and `baseline_unchanged` sets using
canonical fingerprints `(rule_id, cwe, normalized_target)`.

Usage example:
    python3 scripts/09_validation_evidence/baseline_regression_gate.py \
        --baseline baseline.json --current latest.json --fail-severity medium --format json

Limitations & false-positive notes:
- If line numbers shift inside `target` (e.g., `app.py:12` -> `app.py:15`), a
  refactored existing finding may appear as net-new unless `--strip-line-numbers`
  is supplied.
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

TOOL_NAME = "baseline_regression_gate"
TOOL_VERSION = "0.1.0"
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LINE_SUFFIX_RE = re.compile(r":\d+$")


def _fingerprint(item: dict[str, Any], strip_lines: bool) -> str:
    tgt = str(item.get("target", "")).strip().lower().rstrip("/")
    if strip_lines and not tgt.startswith(("http://", "https://")):
        tgt = LINE_SUFFIX_RE.sub("", tgt)
    key = "|".join([str(item.get("rule_id", "")).upper(), str(item.get("cwe") or "").upper(), tgt])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _load_findings(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return [x for x in data["findings"] if isinstance(x, dict)]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    raise ValueError(f"{path} must be a list or JSON object with a 'findings' array.")


def evaluate_gate(
    baseline: list[dict[str, Any]],
    current: list[dict[str, Any]],
    *,
    fail_severity: str = "low",
    strip_lines: bool = False,
) -> tuple[dict[str, Any], bool]:
    base_map = {_fingerprint(x, strip_lines): x for x in baseline}
    curr_map = {_fingerprint(x, strip_lines): x for x in current}

    new_fps = sorted(set(curr_map) - set(base_map))
    resolved_fps = sorted(set(base_map) - set(curr_map))
    unchanged_fps = sorted(set(curr_map) & set(base_map))

    new_findings = [curr_map[fp] for fp in new_fps]
    threshold = SEV_RANK[fail_severity.lower()]
    blocking = [f for f in new_findings if SEV_RANK.get(str(f.get("severity", "info")).lower(), 0) >= threshold]
    passed = len(blocking) == 0

    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "evaluated_at": utc_now_iso(),
        "gate_passed": passed,
        "fail_severity": fail_severity.lower(),
        "strip_line_numbers": strip_lines,
        "counts": {
            "baseline_total": len(base_map),
            "current_total": len(curr_map),
            "unchanged": len(unchanged_fps),
            "resolved": len(resolved_fps),
            "new_total": len(new_findings),
            "new_blocking": len(blocking),
        },
        "new_findings": new_findings,
        "resolved_findings": [base_map[fp] for fp in resolved_fps],
    }
    return payload, passed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CI regression gate comparing current findings vs approved baseline.")
    parser.add_argument("--baseline", required=True, help="Approved baseline JSON report.")
    parser.add_argument("--current", required=True, help="Latest JSON report to evaluate.")
    parser.add_argument("--fail-severity", choices=("info", "low", "medium", "high", "critical"), default="low")
    parser.add_argument("--strip-line-numbers", action="store_true", help="Ignore :line suffixes when fingerprinting code targets.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="Optional output file path.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    bp, cp = Path(args.baseline), Path(args.current)
    if not bp.is_file() or not cp.is_file():
        logger.error("Baseline or current report file not found.")
        return EXIT_INPUT_ERROR

    try:
        payload, passed = evaluate_gate(
            _load_findings(bp),
            _load_findings(cp),
            fail_severity=args.fail_severity,
            strip_lines=args.strip_line_numbers,
        )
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
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Gate Passed: {passed} (fail_severity={payload['fail_severity']})",
            f"Baseline={c['baseline_total']} Current={c['current_total']} Unchanged={c['unchanged']} Resolved={c['resolved']} New={c['new_total']} Blocking={c['new_blocking']}",
        ]
        for f in payload["new_findings"]:
            lines.append(f"  + [{str(f.get('severity', 'info')).upper()}] {f.get('rule_id')} -> {f.get('target')}")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
