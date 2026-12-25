#!/usr/bin/env python3
"""Statically lint regex lists for potential catastrophic backtracking (ReDoS, CWE-1333).

Uses pure static syntax analysis (never runs adversarial backtracking inputs against `re`!):
- Nested quantifiers like `(a+)+`, `([a-zA-Z]+)*`, `(.*a){2,}`, `(a|aa)+`
- Adjacent unbounded wildcards `.*.*` or `.+.+`
- Overlapping alternation inside quantified groups `(foo|foobar)+` / `(\\w|\\d)+`
- Invalid regex syntax

Usage example:
    python3 scripts/11_utilities/regex_redos_heuristic_linter.py --input patterns.txt --format json

Limitations & false-positive notes:
- Heuristic analysis flags suspicious structures; safe linear-time engines (RE2, Rust `regex`)
  are immune to backtracking ReDoS.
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

TOOL_NAME = "regex_redos_heuristic_linter"
TOOL_VERSION = "0.1.0"

NESTED_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,)")
STAR_ADJ_RE = re.compile(r"(?:\.\*|\.\+)(?:[^()]*?)(?:\.\*|\.\+)")
OVERLAP_ALT_RE = re.compile(r"\(([^()|]+)\|([^()|]+)\)\s*(?:[+*]|\{\d+,)")
QUANT_CLASS_OVERLAP = (r"\w", r"\d", r"[a-z]", r"[A-Za-z]", r".")


def _load_patterns(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        return [str(x) for x in (data if isinstance(data, list) else data.get("patterns", []))]
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def lint_patterns(patterns: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for idx, pat in enumerate(patterns, 1):
        try:
            re.compile(pat)
        except re.error as exc:
            findings.append(Finding("REDOS-INVALID-SYNTAX", f"Pattern #{idx} failed compilation: {exc}", "low", "verified", f"{target}:{idx}", "Malformed regex syntax.", "Fix regular expression syntax.", "CWE-20", "high"))
            continue

        if NESTED_QUANT_RE.search(pat):
            findings.append(Finding("REDOS-NESTED-QUANTIFIER", f"Pattern #{idx} contains nested quantifiers (exponential backtracking risk)", "high", "potential", f"{target}:{idx}", f"Pattern `{pat[:80]}` nests quantifiers inside a quantified group (CWE-1333).", "Flatten nested quantifiers, use atomic groups/possessive quantifiers, enforce input length limits, or use RE2.", "CWE-1333", "high", evidence={"pattern": pat[:120]}))
        elif STAR_ADJ_RE.search(pat):
            findings.append(Finding("REDOS-MULTIPLE-DOTSTAR", f"Pattern #{idx} chains multiple unbounded wildcards (.* / .+)", "medium", "potential", f"{target}:{idx}", f"Pattern `{pat[:80]}` can trigger quadratic backtracking on non-matching input.", "Replace wildcards with negated character classes (e.g., `[^/]+`) and bound input lengths.", "CWE-1333", "medium", evidence={"pattern": pat[:120]}))

        for m in OVERLAP_ALT_RE.finditer(pat):
            a, b = m.group(1).strip(), m.group(2).strip()
            if a == b or a.startswith(b) or b.startswith(a) or (any(tok in a for tok in QUANT_CLASS_OVERLAP) and any(tok in b for tok in QUANT_CLASS_OVERLAP)):
                findings.append(Finding("REDOS-OVERLAPPING-ALT", f"Pattern #{idx} has overlapping alternation inside quantified group", "medium", "potential", f"{target}:{idx}", f"Group `({a}|{b})` inside a quantifier may explore exponential paths.", "Make alternation branches mutually exclusive or migrate to a linear-time engine (RE2).", "CWE-1333", "medium", evidence={"pattern": pat[:120]}))
                break

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"patterns_checked": len(patterns)},
        limitations=["Pure static heuristic; never evaluates patterns against backtracking strings."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Statically lint regexes for ReDoS patterns (CWE-1333).")
    parser.add_argument("--input", required=True, help="TXT (one regex/line) or JSON array of patterns.")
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
        report = lint_patterns(_load_patterns(path), str(path))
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
