#!/usr/bin/env python3
"""Deep static JS/TS postMessage & iframe bridge security auditor (CWE-346 / CWE-79).

Targets real HackerOne/Bugcrowd DOM/postMessage bugs in frontend SPAs:
- `addEventListener('message', ...)` handlers omitting `event.origin` verification
- Weak `origin` checks using `.includes()`, `.indexOf()`, `.startsWith()`, or dotless `.endsWith()`
- Outbound `postMessage(..., '*')` leaking messages/tokens to arbitrary framing origins
- Feeding `event.data` / `e.data` directly into `innerHTML`, `outerHTML`, `eval()`, or `location.href`

Usage example:
    python3 scripts/13_web_api_elite/postmessage_and_iframe_bridge_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics check a local window around message listeners; verify exact helper validators.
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

TOOL_NAME = "postmessage_and_iframe_bridge_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".next"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte"}

LISTENER_RE = re.compile(r"""addEventListener\s*\(\s*['"]message['"]""")
ORIGIN_REF_RE = re.compile(r"\b(?:event|ev|e|msg)\.origin\b")
WEAK_ORIGIN_RE = re.compile(r"""\b(?:event|ev|e|msg)\.origin\.(?:includes|indexOf|startsWith)\s*\(|\b(?:event|ev|e|msg)\.origin\.endsWith\s*\(\s*['"](?!\.)[a-z0-9-]+\.[a-z]{2,}['"]\)""", re.I)
WILDCARD_SEND_RE = re.compile(r"""\.postMessage\s*\([^;\n]+,\s*['"]\*['"]\s*\)""")
DATA_SINK_RE = re.compile(r"""(?:innerHTML|outerHTML|document\.write|eval\s*\(|location\.href\s*=)[^;\n]*\b(?:event|ev|e|msg)\.data\b|\b(?:event|ev|e|msg)\.data\b[^;\n]*(?:innerHTML|eval)""")


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        loc = f"{rel}:{idx + 1}"
        if LISTENER_RE.search(line):
            window = "\n".join(lines[idx:min(len(lines), idx + 15)])
            if not ORIGIN_REF_RE.search(window):
                findings.append(Finding("PM-NO-ORIGIN-CHECK", "postMessage listener lacks visible event.origin verification", "high", "potential", loc, "Accepting cross-origin messages without exact `event.origin` validation enables DOM XSS or action hijacking (CWE-346).", "Check `event.origin === 'https://trusted.example'` strictly before processing `event.data`.", "CWE-346", "medium"))
        if WEAK_ORIGIN_RE.search(line):
            findings.append(Finding("PM-WEAK-ORIGIN-CHECK", "postMessage checks event.origin with bypassable substring/prefix/dotless-suffix", "high", "potential", loc, "Loose origin comparisons allow spoofed attacker domains to pass.", "Use exact string equality against a frozen HTTPS origin allowlist.", "CWE-346", "high"))
        if WILDCARD_SEND_RE.search(line):
            findings.append(Finding("PM-WILDCARD-TARGET-ORIGIN", "postMessage sends data with wildcard targetOrigin '*'", "medium", "potential", loc, "Wildcard targetOrigin discloses messages to any framing page.", "Pass the exact expected HTTPS recipient origin instead of `'*'`.", "CWE-346", "high"))
        if DATA_SINK_RE.search(line):
            findings.append(Finding("PM-DATA-TO-DANGEROUS-SINK", "postMessage event.data flows directly into DOM/eval/navigation sink", "critical", "potential", loc, "Passing `event.data` into `innerHTML`, `eval`, or `location.href` risks DOM XSS (CWE-79).", "Parse structured JSON safely, verify origin strictly, and render via `textContent`/React JSX.", "CWE-79", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check over local 15-line handler window."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Deep static JS/TS postMessage and iframe bridge auditor.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
