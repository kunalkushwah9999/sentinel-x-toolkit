#!/usr/bin/env python3
"""Offline minified-JS chunk formatter & security-keyword context extractor (redacted!).

Pure-stdlib, safe text formatter (never executes JS!): adds deterministic line breaks around
`;`/`{`/`}` (with byte caps), then counts and indexes high-value AppSec keywords (`postMessage`,
`innerHTML`, `dangerouslySetInnerHTML`, `localStorage`, `eval(`, `graphql`, `oauth`, `isAdmin`)
with redacted context previews so large SPA bundles are trivial to review!

Usage example:
    python3 scripts/13_web_api_elite/js_beautify_and_sink_context_analyzer.py --input bundle.min.js --format json

Limitations & false-positive notes:
- Heuristic line-breaking is for readability triage only, not AST-accurate JS parsing.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    atomic_write_text,
    configure_logging,
    emit_report,
    utc_now_iso,
)

TOOL_NAME = "js_beautify_and_sink_context_analyzer"
TOOL_VERSION = "0.1.0"
MAX_BYTES = 2_000_000
KEYWORDS = ("postMessage", "innerHTML", "dangerouslySetInnerHTML", "localStorage", "sessionStorage", "document.write", "eval(", "graphql", "isAdmin", "oauth")
SECRET_SCRUB_RE = re.compile(r"""(['"][A-Za-z0-9._~+/=-]{20,}['"])""")


def light_beautify(js: str) -> str:
    clipped = js[:MAX_BYTES]
    out = re.sub(r";(?![\r\n])", ";\n", clipped)
    out = re.sub(r"\{(?![\r\n])", "{\n", out)
    out = re.sub(r"\}(?![\r\n])", "\n}\n", out)
    return out


def analyze_js(path: Path, write_beautified: str | None) -> ToolReport:
    started = utc_now_iso()
    pretty = light_beautify(path.read_text(encoding="utf-8", errors="ignore"))
    if write_beautified:
        atomic_write_text(write_beautified, pretty)
    counts: Counter[str] = Counter()
    samples: list[dict[str, object]] = []
    for ln_no, line in enumerate(pretty.splitlines(), 1):
        for kw in KEYWORDS:
            if kw in line:
                counts[kw] += 1
                if len(samples) < 40:
                    samples.append({"keyword": kw, "line": ln_no, "snippet_redacted": SECRET_SCRUB_RE.sub('"<REDACTED>"', line.strip())[:160]})
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-js-analyzer", str(path), started, utc_now_iso(), [], {"keyword_counts": dict(counts.most_common()), "samples": samples, "values_redacted": True, "lines_formatted": pretty.count("\n") + 1}, ["Heuristic text formatting only; never executes JavaScript."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Format minified JS safely and index security-keyword contexts offline.")
    parser.add_argument("--input", required=True, help="Local JS bundle file.")
    parser.add_argument("--write-formatted", help="Optional path to save lightly formatted JS.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("JS file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = analyze_js(path, args.write_formatted)
        emit_report(report, fmt=args.format, output_path=args.output)
        return EXIT_OK
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
