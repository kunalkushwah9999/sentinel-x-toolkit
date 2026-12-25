#!/usr/bin/env python3
"""Scan JS/TS source code for unvalidated client-side and server-side open-redirect sinks.

Detects `location.href`, `location.assign`, `location.replace`, `window.open`, and Express/Node
`res.redirect` consuming URL sources (`location.search`, `location.hash`, `URLSearchParams`,
`document.referrer`, `req.query`, `req.params`, router query hooks), and specifically flags
naive `startsWith('/')` checks vulnerable to protocol-relative `//evil.example` bypasses.

Usage example:
    python3 scripts/06_js_frontend/js_open_redirect_sink_scan.py \
        --input ./src --format json --fail-on-findings

Limitations & false-positive notes:
- Uses bounded intra-function/window heuristics; cross-file wrapper validators may not be seen.
- Potential findings require manual verification of allowlists and origin parsing.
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

TOOL_NAME = "js_open_redirect_sink_scan"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
MAX_FILE_BYTES = 1_500_000

SINK_RE = re.compile(
    r"(?:\b(?:window\.|document\.)?location(?:\.href)?\s*=\s*(?!['\"](?:https?://|/|#))"
    r"|\b(?:window\.)?location\.(?:assign|replace)\s*\(\s*"
    r"|\bwindow\.open\s*\(\s*"
    r"|\b(?:res|response|reply)\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?"
    r"|\bnavigate\s*\(\s*)"
)
SOURCE_RE = re.compile(
    r"\b(?:URLSearchParams|location\.search|location\.hash|document\.referrer|"
    r"req\.query|req\.params|req\.body|searchParams\.get|router\.query|useSearchParams|"
    r"params\.get|getQueryParam|nextUrl|redirectUrl|returnUrl|returnTo|next|callbackUrl|goto)\b",
    re.I,
)
STRONG_GUARD_RE = re.compile(
    r"\b(?:ALLOWED_REDIRECT|allowedOrigins|allowedHosts|safeRedirect|isSafeRedirect|"
    r"new\s+URL\s*\([^)]+\)\s*\.origin\s*===|url\.origin\s*===\s*window\.location\.origin|"
    r"startsWith\s*\(\s*['\"]\/['\"]\s*\)\s*&&\s*![A-Za-z0-9_$.]+\.startsWith\s*\(\s*['\"]\/\/['\"])"
)
NAIVE_SLASH_GUARD_RE = re.compile(
    r"\.startsWith\s*\(\s*['\"]\/['\"]\s*\)"
)
ASSIGN_VAR_RE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)")
JS_SCHEME_GUARD_RE = re.compile(r"protocol\s*(?:===|!==|==|!=)\s*['\"]https?:|startsWith\s*\(\s*['\"]javascript:", re.I)


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    out: list[Path] = []
    for item in sorted(path.rglob("*")):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file() and item.suffix.lower() in SCAN_EXTS and not item.name.endswith(".min.js"):
            out.append(item)
    return out


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith("//") or s.startswith("/*") or s.startswith("*")


def _is_test_path(path: Path) -> bool:
    low = {p.lower() for p in path.parts}
    return bool(low & {"test", "tests", "__tests__", "spec", "fixtures"}) or ".test." in path.name.lower() or ".spec." in path.name.lower()


def _extract_sink_arg(line: str, match_end: int) -> str:
    rest = line[match_end:].strip()
    return rest.split(";", 1)[0].split(")", 1)[0].strip()


def scan_text(content: str, rel_target: str, is_test: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    tainted_vars: dict[str, int] = {}
    seen: set[tuple[str, int]] = set()

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _is_comment(line):
            continue

        # Track simple local variable taints from redirect URL sources
        m_var = ASSIGN_VAR_RE.search(line)
        if m_var and SOURCE_RE.search(m_var.group(2)):
            tainted_vars[m_var.group(1)] = line_no

        m_sink = SINK_RE.search(line)
        if not m_sink:
            continue

        arg_text = _extract_sink_arg(line, m_sink.end())
        # Skip literal string destinations
        if re.match(r"^['\"][^'\"]*['\"]$", arg_text):
            continue
        # Skip template literals with strictly static paths
        if re.match(r"^`[^`$]*`$", arg_text):
            continue

        window_back = "\n".join(lines[max(0, idx - 12):idx + 1])
        direct_source = bool(SOURCE_RE.search(arg_text))
        tainted_hit = next((v for v in tainted_vars if re.search(rf"\b{re.escape(v)}\b", arg_text) and idx - tainted_vars[v] < 40), None)
        if not direct_source and not tainted_hit:
            continue

        # Check guard quality
        has_strong_guard = bool(STRONG_GUARD_RE.search(window_back))
        has_naive_slash = bool(NAIVE_SLASH_GUARD_RE.search(window_back)) and not has_strong_guard

        if has_strong_guard:
            continue

        if has_naive_slash:
            rule_id = "JS-REDIRECT-NAIVE-PREFIX"
            sev = "medium"
            title = "Redirect guard uses startsWith('/') without blocking '//' or '\\' bypasses"
            desc = "Protocol-relative URLs like '//example.org' (or '/\\example.org' in browsers) pass a naive startsWith('/') check."
            rem = "Parse with `new URL(input, location.origin)` and require `url.origin === location.origin` and http(s) protocol, or enforce an exact allowlist."
        elif not JS_SCHEME_GUARD_RE.search(window_back) and "location" in m_sink.group(0):
            rule_id = "JS-REDIRECT-UNVALIDATED-SINK"
            sev = "high" if direct_source else "medium"
            title = "Redirect/navigation sink consumes URL/query parameter without visible origin validation"
            desc = f"Navigation sink uses untrusted source ({'inline' if direct_source else f'variable {tainted_hit}'}) without a visible allowlist or same-origin URL check."
            rem = "Validate destination against an allowlist of relative paths or same-origin URLs (checking protocol is http/https)."
        else:
            rule_id = "JS-REDIRECT-REVIEW"
            sev = "medium"
            title = "Dynamic redirect sink uses query/param input"
            desc = f"Redirect sink consumes input derived from {'inline source' if direct_source else f'variable {tainted_hit}'}."
            rem = "Verify server/client allowlist prevents cross-origin and javascript: redirects."

        if (rule_id, line_no) in seen:
            continue
        seen.add((rule_id, line_no))
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity="low" if is_test and sev in ("high", "critical") else sev,
                status="potential",
                target=f"{rel_target}:{line_no}",
                description=desc,
                remediation=rem,
                cwe="CWE-601",
                confidence="low" if is_test else ("high" if has_naive_slash or direct_source else "medium"),
                evidence={
                    "line": line_no,
                    "sink": m_sink.group(0).strip()[:60],
                    "tainted_var": tainted_hit,
                    "snippet": line.strip()[:140],
                },
                false_positive_notes="Confirm whether upstream helper or React Router guards sanitize the destination."
                + (" Located in test/spec path." if is_test else ""),
            )
        )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    skipped_large = 0
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(text, rel, is_test=_is_test_path(fpath)))
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files) - skipped_large,
            "skipped_large_files": skipped_large,
        },
        limitations=[
            "Does not perform inter-procedural taint tracking across imported helper modules.",
            "Template frameworks with custom link sanitizers are not modeled.",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect unvalidated JS/TS open-redirect sinks and naive prefix checks (CWE-601).")
    parser.add_argument("--input", required=True, help="JS/TS file or directory to scan.")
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
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
