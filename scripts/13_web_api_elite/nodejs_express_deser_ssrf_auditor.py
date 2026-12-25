#!/usr/bin/env python3
"""Static Node.js / Express high-impact sink auditor (deserialization, exec, eval, SSRF, XSS).

Checks `.js`/`.ts`/`.mjs`/`.cjs` server files for critical Node.js bugs:
- `eval(`, `new Function(`, `vm.runInNewContext(` / `vm.runInThisContext(` (sandbox escapes!)
- `serialize.unserialize(` (`node-serialize` RCE) / `yaml.load(` (unsafe older js-yaml)
- `child_process.exec(` / `execSync(` with template/request input
- `axios`/`fetch` invoked with `req.query`/`req.body`/`req.params` (SSRF review)
- Reflected `res.send(` / `res.end(` directly emitting `req.query`/`req.params`

Usage example:
    python3 scripts/13_web_api_elite/nodejs_express_deser_ssrf_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics cannot prove taint reachability across files; confirm manually.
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

TOOL_NAME = "nodejs_express_deser_ssrf_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".next"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("NODE-CODE-EVAL", "critical", "CWE-94", re.compile(r"\b(?:eval|new\s+Function|vm\.runIn(?:New|This)Context)\s*\("), "Dynamic JS code execution / vm sandbox primitive detected", "Eliminate dynamic code execution; Node `vm` is not a security sandbox."),
    ("NODE-UNSAFE-DESER", "critical", "CWE-502", re.compile(r"\b(?:serialize\.unserialize|unserialize|jsYaml\.load)\s*\("), "Potentially unsafe Node deserialization API detected", "Use `JSON.parse()` or `yaml.load(..., { schema: JSON_SCHEMA })`."),
    ("NODE-CHILD-PROCESS-EXEC", "high", "CWE-78", re.compile(r"\b(?:exec|execSync)\s*\([^;\n]*(?:req\.|\$\{|\+)"), "child_process exec/execSync with dynamic input", "Use `execFile()` with fixed executable path and validated argv array."),
    ("NODE-OUTBOUND-REQ-SSRF", "high", "CWE-918", re.compile(r"\b(?:axios(?:\.get|\.post)?|fetch|got)\s*\([^;\n]*req\.(?:query|body|params)"), "Outbound HTTP call consumes raw request input (SSRF review)", "Validate URL scheme/host against an allowlist and block internal/metadata IPs after DNS resolution."),
    ("NODE-RES-SEND-REFLECTED", "high", "CWE-79", re.compile(r"\bres\.(?:send|write|end)\s*\([^;\n]*req\.(?:query|params|body)"), "Express response directly outputs request parameter (reflected XSS review)", "Encode HTML output or return `res.json()` with explicit Content-Type."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Node.js/Express pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Node.js source audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Node.js / Express deserialization, exec, eval, SSRF, XSS auditor.")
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
