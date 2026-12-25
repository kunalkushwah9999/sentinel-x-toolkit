#!/usr/bin/env python3
"""Static auditor for `postMessage` listeners and wildcard `targetOrigin` senders in JS/TS.

Flags:
- `.postMessage(..., "*")` wildcard targetOrigin sends.
- `addEventListener("message", ...)` or `.onmessage = ...` listeners lacking an
  `origin` check within the surrounding handler window.
- Weak origin checks using `.indexOf(...)` / `.includes(...)` / `.startsWith(...)`
  instead of strict equality (`===`).

Usage example:
    python3 scripts/06_js_frontend/js_postmessage_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Uses a heuristic line window (next 20 lines) rather than a full JS AST;
  helpers calling external `isAllowedOrigin()` functions may still trigger `potential`.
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

TOOL_NAME = "js_postmessage_auditor"
TOOL_VERSION = "0.1.0"
SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html"}

SEND_WILDCARD_RE = re.compile(r"\.postMessage\s*\([^)]*,\s*['\"]\*['\"]\s*\)")
LISTENER_RE = re.compile(r"""(?:addEventListener\s*\(\s*['"]message['"]|\.onmessage\s*=)""")
ORIGIN_CHECK_RE = re.compile(r"\.origin\b")
WEAK_ORIGIN_RE = re.compile(r"\.origin\s*\.\s*(?:indexOf|includes|search|startsWith|endsWith)\s*\(")


def scan_text(text: str, source_file: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []

    for idx, line in enumerate(lines):
        ln = idx + 1
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")) or "sentinelx: ignore-postmsg" in line:
            continue

        if SEND_WILDCARD_RE.search(line):
            findings.append(
                Finding(
                    rule_id="JS-POSTMSG-WILDCARD-TARGET",
                    title="postMessage() called with wildcard '*' targetOrigin",
                    severity="medium",
                    status="potential",
                    target=f"{source_file}:{ln}",
                    description="Wildcard `targetOrigin` delivers message payloads to any origin hosting the target window.",
                    remediation="Specify the exact expected recipient origin (`https://trusted.example`).",
                    cwe="CWE-346",
                    confidence="high",
                    false_positive_notes="Acceptable only for non-sensitive public notifications.",
                )
            )

        if LISTENER_RE.search(line):
            end_idx = min(len(lines), idx + 20)
            for next_i in range(idx + 1, end_idx):
                if LISTENER_RE.search(lines[next_i]):
                    end_idx = next_i
                    break
            window = "\n".join(lines[idx:end_idx])
            if not ORIGIN_CHECK_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="JS-POSTMSG-NO-ORIGIN-CHECK",
                        title="postMessage listener lacks visible origin validation",
                        severity="high",
                        status="potential",
                        target=f"{source_file}:{ln}",
                        description="No `.origin` check appeared within 20 lines of this `message` listener.",
                        remediation="Check `if (event.origin !== 'https://trusted.example') return;` before processing `event.data`.",
                        cwe="CWE-346",
                        confidence="medium",
                        false_positive_notes="Origin validation may occur inside an extracted helper function.",
                    )
                )
            elif WEAK_ORIGIN_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="JS-POSTMSG-WEAK-ORIGIN-CHECK",
                        title="postMessage listener uses substring/prefix origin check",
                        severity="high",
                        status="potential",
                        target=f"{source_file}:{ln}",
                        description="Using `indexOf`/`includes`/`startsWith` on `event.origin` is bypassable via lookalike domains.",
                        remediation="Compare `event.origin` using strict exact equality (`===`) against an allowlist Set.",
                        cwe="CWE-346",
                        confidence="high",
                    )
                )

    return findings


def scan_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if p.is_file() and p.suffix.lower() in SUFFIXES and "node_modules" not in p.parts
    ]
    findings: list[Finding] = []
    for fp in files:
        findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), str(fp)))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Line-window heuristic lacks full JS AST scope resolution."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit JS/TS postMessage handlers and senders offline.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
        report = scan_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
