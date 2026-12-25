#!/usr/bin/env python3
"""Compute Shannon entropy and character-class statistics on strings/files for safe triage.

Privacy & safety guarantee:
- Supports reading from `--input <file>` or `--text <string>`.
- NEVER echoes raw high-entropy strings (prevents accidental credential leaks in logs!).

Usage example:
    python3 scripts/11_utilities/entropy_analyzer.py --input candidate.txt --format json

Limitations & false-positive notes:
- High entropy alone does not prove a value is a secret (UUIDs, gzip blobs, hashes, and random
  identifiers also exhibit high entropy).
"""

from __future__ import annotations

import argparse
import math
import sys
from collections import Counter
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

TOOL_NAME = "entropy_analyzer"
TOOL_VERSION = "0.1.0"


def _analyze_str(s: str) -> dict[str, object]:
    n = len(s)
    if n == 0:
        return {"length": 0, "shannon_entropy": 0.0, "unique_chars": 0, "classes": []}
    counts = Counter(s)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    classes: list[str] = []
    if any(ch.islower() for ch in s):
        classes.append("lower")
    if any(ch.isupper() for ch in s):
        classes.append("upper")
    if any(ch.isdigit() for ch in s):
        classes.append("digit")
    if any(not ch.isalnum() for ch in s):
        classes.append("symbol")
    return {"length": n, "shannon_entropy": round(ent, 3), "unique_chars": len(counts), "classes": classes}


def analyze(samples: list[str], threshold: float, min_len: int, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    stats = []
    for idx, raw in enumerate(samples, 1):
        s = raw.strip()
        if not s:
            continue
        info = _analyze_str(s)
        info["sample_index"] = idx
        stats.append(info)
        if int(info["length"]) >= min_len and float(info["shannon_entropy"]) >= threshold:  # type: ignore[arg-type]
            findings.append(
                Finding(
                    rule_id="ENTROPY-HIGH-SAMPLE",
                    title=f"High-entropy string detected (sample #{idx}, H={info['shannon_entropy']}, len={info['length']})",
                    severity="low",
                    status="potential",
                    target=f"{target}:sample-{idx}",
                    description="Sample exceeds entropy threshold (raw value redacted). May be a secret, token, hash, or random ID.",
                    remediation="Confirm context; if secret material, rotate and move to a secrets manager.",
                    cwe="CWE-798",
                    confidence="low",
                    evidence={**info, "value_redacted": True},
                    false_positive_notes="UUIDs, checksums, and compressed/Base64 assets naturally have high entropy.",
                )
            )
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"samples_analyzed": len(stats), "threshold": threshold, "min_length": min_len, "results": stats, "values_redacted": True},
        limitations=["Entropy is a triage signal only; always verify context before classifying as a secret."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute Shannon entropy and charset stats safely (redacted).")
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--input", help="Text file (one sample per line).")
    grp.add_argument("--text", help="Single string to analyze.")
    parser.add_argument("--threshold", type=float, default=4.0)
    parser.add_argument("--min-length", type=int, default=16)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    try:
        if args.input:
            p = Path(args.input)
            if not p.is_file():
                logger.error("Input file not found: %s", p)
                return EXIT_INPUT_ERROR
            samples = p.read_text(encoding="utf-8", errors="ignore").splitlines()
            target = str(p)
        else:
            samples = [args.text]
            target = "cli-text"
        report = analyze(samples, args.threshold, args.min_length, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
