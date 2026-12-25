#!/usr/bin/env python3
"""Static auditor for unkeyed forwarding headers & cache-poisoning patterns (CWE-349 / CWE-444).

Detects Python/JS/Java/PHP/Go code and reverse-proxy configs reading commonly unkeyed headers:
- `X-Forwarded-Host`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Scheme`,
  `X-Forwarded-Prefix`, `Forwarded`
Especially flags modules that read those headers alongside `Cache-Control: public`, `s-maxage`,
or CDN cache directives (`proxy_cache`), or trust `X-Original-URL` / `X-Rewrite-URL` for routing!

Usage example:
    python3 scripts/13_web_api_elite/cache_key_poisoning_code_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Safe when headers are stripped/overwritten by a trusted edge proxy and excluded from security
  decisions or cacheable URLs; confirm CDN cache-key rules separately.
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

TOOL_NAME = "cache_key_poisoning_code_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".go", ".php", ".rb", ".conf", ".nginx"}

UNKEYED_HDR_RE = re.compile(r"""(?:x-forwarded-host|x-host|x-forwarded-scheme|x-forwarded-prefix|\$http_x_forwarded_host)""", re.I)
OVERRIDE_URL_RE = re.compile(r"""(?:x-original-url|x-rewrite-url|x-http-method-override)""", re.I)
CACHE_PUBLIC_RE = re.compile(r"""(?:cache-control[^\n]*public|s-maxage\s*=\s*[1-9]|proxy_cache\s+\w+)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    is_cached = bool(CACHE_PUBLIC_RE.search(content))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if UNKEYED_HDR_RE.search(line):
            sev = "high" if is_cached else "medium"
            findings.append(
                Finding(
                    rule_id="CACHE-POISON-UNKEYED-HEADER",
                    title="Code/config reads unkeyed forwarding header (cache-poisoning / host-spoof review)",
                    severity=sev,
                    status="potential",
                    target=loc,
                    description="Trusting `X-Forwarded-Host`/`X-Host`/`X-Forwarded-Scheme` in cached responses or link builders risks web cache poisoning or reset-link hijacking.",
                    remediation="Strip untrusted forwarding headers at the edge, build URLs from a canonical server origin, and include varying headers in cache keys/Vary only if intentionally safe.",
                    cwe="CWE-349",
                    confidence="high" if is_cached else "medium",
                    evidence={"public_cache_seen_in_file": is_cached},
                )
            )
        if OVERRIDE_URL_RE.search(line):
            findings.append(
                Finding(
                    rule_id="ROUTING-OVERRIDE-HEADER-TRUST",
                    title="Application reads X-Original-URL / X-Rewrite-URL / method-override header",
                    severity="high",
                    status="potential",
                    target=loc,
                    description="Honoring URL/method override headers can bypass WAF/reverse-proxy path ACLs and poison caches.",
                    remediation="Disable URL/method override headers on external traffic or strip them at the edge proxy.",
                    cwe="CWE-436",
                    confidence="medium",
                )
            )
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
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Static source/config scan only; CDN cache-key rules are outside local code visibility."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for unkeyed forwarding headers and cache-poisoning patterns.")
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
