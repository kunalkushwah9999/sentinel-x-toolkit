#!/usr/bin/env python3
"""Deep static auditor for server-side CORS origin-validation bypasses (CWE-942).

Targets the exact real-world CORS bugs reported across HackerOne / Bugcrowd programs:
- Substring match: `origin.includes("example.com")` / `"example.com" in origin`
- Prefix match: `origin.startsWith("https://example.com")` (`https://example.com.evil.test`!)
- Suffix match without leading dot: `origin.endsWith("example.com")` (`evilexample.com`!)
- Blindly echoing `req.headers.origin` or `Access-Control-Allow-Origin: $http_origin`
- Allowing `Origin: null` alongside credentials
- Express `cors({ origin: true, credentials: true })` / Django `CORS_ALLOW_ALL_ORIGINS = True`

Usage example:
    python3 scripts/13_web_api_elite/cors_origin_regex_bypass_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static source/config scan only; confirm runtime preflight headers against unapproved origins.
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

TOOL_NAME = "cors_origin_regex_bypass_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".go", ".php", ".rb", ".conf", ".nginx"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("CORS-BYPASS-SUBSTRING", "high", re.compile(r"(?:\borigin\.(?:includes|indexOf|contains)\s*\(['\"][^'\"]+['\"]|['\"][a-z0-9.-]+\.[a-z]{2,}['\"]\s+in\s+origin\b)", re.I), "CORS origin validated with substring match", "Replace substring checks with exact origin set lookup after URL parsing."),
    ("CORS-BYPASS-PREFIX", "high", re.compile(r"\borigin\.(?:startsWith|startswith)\s*\(['\"]https?://[^'\"]+['\"]\)", re.I), "CORS origin validated with prefix match (suffix bypass risk!)", "Compare exact `origin` strings against an allowlist or parse hostname strictly."),
    ("CORS-BYPASS-SUFFIX-NO-DOT", "high", re.compile(r"\borigin\.(?:endsWith|endswith)\s*\(['\"](?!\.)[a-z0-9-]+\.[a-z]{2,}['\"]\)", re.I), "CORS origin endsWith() check omits leading '.' (matches evilexample.com!)", "Parse `url.hostname` and check exact equality or `.endswith('.example.com')` with HTTPS scheme."),
    ("CORS-BLIND-REFLECTION", "high", re.compile(r"(?:Access-Control-Allow-Origin['\"]?\s*[,:=]\s*(?:req\.headers\.origin|request\.headers\.get\(['\"]origin['\"]\)|\$http_origin))", re.I), "Access-Control-Allow-Origin reflects raw request Origin header", "Verify Origin against an explicit static HTTPS allowlist before reflecting."),
    ("CORS-ALLOW-ALL-CREDS", "high", re.compile(r"\b(?:CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|origin\s*:\s*true\b)", re.I), "Framework CORS configured to reflect/allow all origins", "Configure explicit `CORS_ALLOWED_ORIGINS` list containing trusted HTTPS origins only."),
    ("CORS-ALLOW-NULL", "high", re.compile(r"(?:origin\s*===?\s*['\"]null['\"]|['\"]null['\"]\s*===\s*origin|allowedOrigins.*['\"]null['\"])", re.I), "CORS policy explicitly permits 'null' origin", "Remove `'null'` from allowed CORS origins."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Insecure CORS validation pattern '{rule_id}' detected (CWE-942).", rem, "CWE-942", "high" if rule_id in {"CORS-BYPASS-PREFIX", "CORS-BYPASS-SUFFIX-NO-DOT", "CORS-ALLOW-NULL"} else "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static source/config scan only; confirm runtime headers with authorized tests."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for CORS origin regex/prefix/suffix bypasses (CWE-942).")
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
