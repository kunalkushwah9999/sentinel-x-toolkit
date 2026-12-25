#!/usr/bin/env python3
"""Static Ruby on Rails security auditor (CWE-502/352/94/78).

Checks `.rb` files for high-impact Rails/Ruby bugs:
- `YAML.load(` (unsafe deserialization -> prefer `YAML.safe_load`)
- `Marshal.load(` (arbitrary object deserialization)
- `eval(` / `instance_eval(` / `class_eval(` on dynamic input
- `constantize` / `safe_constantize` or `send(` driven by `params[`
- `skip_before_action :verify_authenticity_token` (CSRF bypass!)
- `URI.open(params[` / `open(params[` (SSRF / command injection in legacy Ruby `Kernel#open`!)

Usage example:
    python3 scripts/13_web_api_elite/ruby_rails_security_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Stateless Bearer-only Rails API controllers may intentionally skip CSRF checks; verify auth mechanism.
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

TOOL_NAME = "ruby_rails_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "vendor", "node_modules", "log", "tmp"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("RAILS-YAML-LOAD", "critical", "CWE-502", re.compile(r"\bYAML\.load\s*\("), "Unsafe YAML.load() detected", "Use `YAML.safe_load()` with explicit `permitted_classes`."),
    ("RAILS-MARSHAL-LOAD", "critical", "CWE-502", re.compile(r"\bMarshal\.load\s*\("), "Unsafe Marshal.load() deserialization detected", "Replace `Marshal.load` with JSON serialization."),
    ("RAILS-DYNAMIC-EVAL", "critical", "CWE-94", re.compile(r"\b(?:eval|instance_eval|class_eval|module_eval)\s*\("), "Ruby dynamic code evaluation detected", "Remove dynamic eval; use explicit case/dispatch maps."),
    ("RAILS-CONSTANTIZE-SEND-PARAMS", "high", "CWE-470", re.compile(r"""(?:params\[[^\]]+\][^;\n]*\.(?:safe_)?constantize|\bsend\s*\(\s*params\[)"""), "Dynamic constantize/send invoked with request params", "Map parameter values strictly against an allowlist hash."),
    ("RAILS-CSRF-SKIP", "medium", "CWE-352", re.compile(r"\bskip_before_action\s+:verify_authenticity_token\b"), "Rails controller skips CSRF authenticity verification", "Confirm endpoint is strictly stateless Bearer-token auth (no cookie session)."),
    ("RAILS-OPEN-PARAMS", "high", "CWE-78", re.compile(r"\b(?:URI\.)?open\s*\(\s*params\["), "open()/URI.open() called directly on request params", "Use explicit allowlisted URL fetchers or safe `File.open` on server-generated paths."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Rails security pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.rb")) if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Ruby/Rails source scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Ruby on Rails security auditor.")
    parser.add_argument("--input", required=True, help="Ruby file or directory to audit.")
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
