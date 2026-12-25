#!/usr/bin/env python3
"""Static scanner for potentially risky DOM and code-evaluation sinks in JS/TS/HTML.

Usage example:
    python3 scripts/06_js_frontend/js_dangerous_sink_scanner.py --input ./src --format json

Limitations & false-positive notes:
- Pattern-based static review only; cannot trace full taint flow from untrusted
  sources (e.g., DOMPurify-sanitized `innerHTML` triggers a `potential` finding).
- Never reports a confirmed XSS vulnerability from sink presence alone.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "js_dangerous_sink_scanner"
TOOL_VERSION = "0.1.0"
SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm"}

SINKS: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    ("JS-SINK-EVAL", "Dynamic eval() invocation", "high", "CWE-95", re.compile(r"\beval\s*\(")),
    ("JS-SINK-FUNCTION", "Dynamic new Function() constructor", "high", "CWE-95", re.compile(r"\bnew\s+Function\s*\(")),
    ("JS-SINK-INNERHTML", "Direct innerHTML/outerHTML assignment", "medium", "CWE-79", re.compile(r"\.(?:innerHTML|outerHTML)\s*=")),
    ("JS-SINK-DOC-WRITE", "document.write() / writeln() call", "medium", "CWE-79", re.compile(r"\bdocument\.writeln?\s*\(")),
    ("JS-SINK-REACT-DANGER", "React dangerouslySetInnerHTML usage", "medium", "CWE-79", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("JS-SINK-INSERT-ADJ", "insertAdjacentHTML() call", "medium", "CWE-79", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("JS-SINK-STRING-TIMER", "String-argument setTimeout/setInterval", "medium", "CWE-95", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*[\"']")),
)


def scan_text(text: str, source_file: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")) or "sentinelx: ignore-sink" in line:
            continue
        for rule_id, title, sev, cwe, pattern in SINKS:
            if pattern.search(line):
                snippet = stripped[:160]
                sanitized_hint = "dompurify" in line.lower() or "sanitize" in line.lower()
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity="low" if sanitized_hint else sev,
                        status="potential",
                        target=f"{source_file}:{line_no}",
                        description=f"Matched sink pattern: `{snippet}`.",
                        remediation="Prefer safe DOM APIs (`textContent`, framework auto-escaping) or sanitize strictly with an audited library.",
                        cwe=cwe,
                        confidence="low" if sanitized_hint else "medium",
                        false_positive_notes="Sink presence does not prove XSS; verify whether untrusted input reaches it without escaping/sanitization.",
                    )
                )
    return findings


def scan_path(target_path: Path, max_bytes: int = 2_000_000) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if p.is_file() and p.suffix.lower() in SUFFIXES and "node_modules" not in p.parts
    ]
    scanned = 0
    skipped = 0
    for fp in files:
        if fp.stat().st_size > max_bytes:
            skipped += 1
            continue
        scanned += 1
        findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), str(fp)))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": scanned, "files_skipped": skipped},
        limitations=[
            "Regex-based scan lacks AST taint tracking; review flagged sinks manually.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan JS/TS/HTML files for risky DOM/eval sinks.")
    parser.add_argument("--input", required=True, help="File or directory path.")
    parser.add_argument("--max-bytes", type=int, default=2_000_000, help="Skip files larger than this limit.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    try:
        report = scan_path(target, max_bytes=args.max_bytes)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
