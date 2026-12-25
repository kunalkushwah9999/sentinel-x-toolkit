#!/usr/bin/env python3
"""Render SENTINEL-X JSON reports into clean, submission-ready Markdown summaries.

Suitable for HackerOne drafts, GitHub Security Advisories, PR reviews, or internal triage docs:
- Executive severity summary table
- Findings sorted Critical -> High -> Medium -> Low -> Info
- Escapes Markdown control characters in untrusted target/title cells
- Preserves `status` (`verified` vs `potential`), `CWE`, `confidence`, `false_positive_notes`,
  and tool `limitations` honestly!

Usage example:
    python3 scripts/09_validation_evidence/report_markdown_renderer.py \
        --input deduped.json --output summary.md

Limitations & false-positive notes:
- Renders report fields verbatim; run `evidence_redactor.py` first if ingesting third-party reports.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import EXIT_INPUT_ERROR, EXIT_OK, EXIT_RUNTIME_ERROR, atomic_write_text, configure_logging

TOOL_NAME = "report_markdown_renderer"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _esc(val: Any) -> str:
    return str(val if val is not None else "").replace("|", r"\|").replace("\n", " ").strip()


def render_markdown(data: dict[str, Any]) -> str:
    tool = _esc(data.get("tool", "sentinel-x-report"))
    ver = _esc(data.get("version", ""))
    mode = _esc(data.get("mode", "offline"))
    target = _esc(data.get("target", ""))
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Input JSON must contain a 'findings' array.")

    findings = sorted(
        [f for f in raw_findings if isinstance(f, dict)],
        key=lambda x: (SEV_ORDER.get(str(x.get("severity", "info")).lower(), 5), str(x.get("rule_id", ""))),
    )
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = str(f.get("severity", "info")).lower()
        counts[s] = counts.get(s, 0) + 1

    lines = [
        f"# Security Assessment Summary — `{tool}`" + (f" v{ver}" if ver else ""),
        "",
        f"- **Target:** `{target}`",
        f"- **Mode:** `{mode}`",
        f"- **Total Findings:** `{len(findings)}`",
        "",
        "## Severity Breakdown",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {counts['info']} |",
        "",
    ]

    if not findings:
        lines.append("_No findings reported._")
    else:
        lines.extend([
            "## Findings",
            "",
            "| # | Severity | Status | Rule | CWE | Target | Title |",
            "|---:|---|---|---|---|---|---|",
        ])
        for idx, f in enumerate(findings, 1):
            lines.append(
                f"| {idx} | `{_esc(f.get('severity', 'info')).upper()}` | `{_esc(f.get('status', 'potential'))}` "
                f"| `{_esc(f.get('rule_id', ''))}` | {_esc(f.get('cwe') or '-')} | `{_esc(f.get('target', ''))}` "
                f"| {_esc(f.get('title', ''))} |"
            )
        lines.append("")
        lines.append("## Details")
        lines.append("")
        for idx, f in enumerate(findings, 1):
            lines.extend([
                f"### {idx}. [{_esc(f.get('severity', 'info')).upper()}] {_esc(f.get('title', f.get('rule_id', 'Finding')))}",
                "",
                f"- **Rule:** `{_esc(f.get('rule_id', ''))}` | **Status:** `{_esc(f.get('status', 'potential'))}` | **Confidence:** `{_esc(f.get('confidence', 'medium'))}` | **CWE:** `{_esc(f.get('cwe') or 'N/A')}`",
                f"- **Target:** `{_esc(f.get('target', ''))}`",
                f"- **Description:** {_esc(f.get('description', ''))}",
                f"- **Remediation:** {_esc(f.get('remediation', ''))}",
            ])
            if f.get("false_positive_notes"):
                lines.append(f"- **False-Positive Note:** {_esc(f['false_positive_notes'])}")
            lines.append("")

    lims = data.get("limitations") or []
    if lims:
        lines.extend(["## Limitations", ""])
        for lim in lims:
            lines.append(f"- {_esc(lim)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Render SENTINEL-X JSON reports into clean Markdown summaries.")
    parser.add_argument("--input", required=True, help="SENTINEL-X report JSON file.")
    parser.add_argument("--output", help="Optional Markdown output path (default: stdout).")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input JSON not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        md = render_markdown(json.loads(path.read_text(encoding="utf-8")))
        if args.output:
            atomic_write_text(args.output, md)
        else:
            sys.stdout.write(md)
        return EXIT_OK
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
