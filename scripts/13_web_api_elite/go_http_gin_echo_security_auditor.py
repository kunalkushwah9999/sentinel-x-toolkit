#!/usr/bin/env python3
"""Static Go web/API security auditor (net/http, Gin, Echo, Fiber).

Checks `.go` files for high-impact Go backend security bugs:
- `InsecureSkipVerify: true` (disables TLS verification -> MitM!)
- Dynamic SQL via `fmt.Sprintf` passed to `.Query`/`.Exec`/`.Raw`
- `exec.Command("sh", "-c", ...)` / `bash -c` command injection sinks
- `http.Get`/`http.Post` on dynamic variables (SSRF review!)
- `http.Server{}` missing `ReadHeaderTimeout` (Slowloris exposure!)
- Gin/Echo CORS `AllowAllOrigins: true` paired with `AllowCredentials: true`

Usage example:
    python3 scripts/13_web_api_elite/go_http_gin_echo_security_auditor.py --input ./cmd --format json

Limitations & false-positive notes:
- Static regex heuristics only; verify allowlists/timeouts configured in shared wrappers.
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

TOOL_NAME = "go_http_gin_echo_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "vendor", "node_modules", "__pycache__"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("GO-TLS-SKIP-VERIFY", "high", "CWE-295", re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"), "Go TLS InsecureSkipVerify: true disables certificate validation", "Remove `InsecureSkipVerify: true`; pin internal CAs via `RootCAs`."),
    ("GO-SQL-SPRINTF", "high", "CWE-89", re.compile(r"""\.(?:Query|QueryRow|Exec|Raw)\s*\(\s*fmt\.Sprintf\s*\("""), "Go SQL query built with fmt.Sprintf()", "Use `$1`/`?` placeholder bindings instead of string formatting."),
    ("GO-SHELL-DASH-C", "high", "CWE-78", re.compile(r"""exec\.Command\s*\(\s*['"](?:sh|bash|/bin/sh|/bin/bash)['"]\s*,\s*['"]-c['"]"""), "Go exec.Command invokes shell interpreter (-c)", "Invoke target binary directly with fixed argv slices (no shell interpreter)."),
    ("GO-HTTP-DYNAMIC-URL", "medium", "CWE-918", re.compile(r"""\bhttp\.(?:Get|Post|Head)\s*\(\s*(?!['"]https?://)"""), "Go http.Get/Post uses non-literal URL (SSRF review)", "Validate scheme, host allowlist, and resolved IP inside a custom `DialContext`."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"AllowAllOrigins\s*:\s*true", content) and re.search(r"AllowCredentials\s*:\s*true", content):
        findings.append(Finding("GO-CORS-WILDCARD-CREDS", "Go CORS sets AllowAllOrigins: true with AllowCredentials: true", "critical", "potential", rel, "Permissive CORS with credentials weakens origin isolation.", "Replace `AllowAllOrigins` with explicit `AllowOrigins` slice.", "CWE-942", "high"))
    if "http.Server{" in content and "ReadHeaderTimeout" not in content:
        findings.append(Finding("GO-HTTP-NO-READHEADERTIMEOUT", "http.Server literal omits ReadHeaderTimeout", "medium", "potential", rel, "Missing `ReadHeaderTimeout` exposes Go servers to slow-header exhaustion.", "Set `ReadHeaderTimeout: 5 * time.Second` (plus `ReadTimeout`/`WriteTimeout`).", "CWE-400", "high"))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Go backend security pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.go"))
        if not any(part in SKIP_DIRS for part in p.parts) and not p.name.endswith("_test.go")
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Go source audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Go web/API security auditor.")
    parser.add_argument("--input", required=True, help="Go file or directory to audit.")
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
