#!/usr/bin/env python3
"""Detect HTTP Basic Authentication usage in proxy configs, OpenAPI specs, and source code.

Privacy & safety guarantee:
- NEVER echoes credential values, Base64 blobs, or passwords if found in `Authorization: Basic ...`
  headers or `https://user:pass@host` URLs.

Checks:
- Nginx `auth_basic` / Apache `AuthType Basic` (note TLS & MFA gaps!)
- OpenAPI `securitySchemes` declaring `scheme: basic` or Swagger 2.0 `type: basic`
- Source code `Authorization: Basic ...`, `HTTPBasicAuth(`, `auth_basic`, or URL userinfo credentials

Usage example:
    python3 scripts/05_auth_session/basic_auth_usage_detector.py --input ./repo --format json

Limitations & false-positive notes:
- Basic Auth over TLS may be acceptable for short-lived machine-to-machine tokens or local dev
  gates; human interactive login should prefer OIDC/OAuth2 + MFA.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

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

TOOL_NAME = "basic_auth_usage_detector"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".conf", ".htaccess", ".yaml", ".yml", ".json", ".ini", ".cfg", ".env"}

BASIC_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("BASICAUTH-HARDCODED-HEADER", re.compile(r"Authorization['\"]?\s*[:=]\s*['\"]?Basic\s+[A-Za-z0-9+/=]{6,}", re.I), "high", "Hardcoded HTTP Basic Authorization header detected (value redacted)"),
    ("BASICAUTH-CLIENT-CALL", re.compile(r"\b(?:HTTPBasicAuth|basicAuth|setBasicAuth|Authorization:\s*Basic)\b", re.I), "medium", "HTTP Basic Authentication usage detected in code"),
    ("BASICAUTH-PROXY-CONFIG", re.compile(r"^\s*(?:auth_basic\s+(?!off\b)|AuthType\s+Basic\b)", re.I), "medium", "Reverse-proxy Basic Authentication configured"),
    ("BASICAUTH-URL-USERINFO", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@[A-Za-z0-9.-]+"), "high", "URL embeds username:password credentials (value redacted)"),
]


def _check_openapi_obj(doc: dict[str, Any], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    schemes = ((doc.get("components") or {}).get("securitySchemes")) or doc.get("securityDefinitions") or {}
    if isinstance(schemes, dict):
        for sname, sdef in sorted(schemes.items()):
            if not isinstance(sdef, dict):
                continue
            if str(sdef.get("type", "")).lower() == "basic" or (str(sdef.get("type", "")).lower() == "http" and str(sdef.get("scheme", "")).lower() == "basic"):
                findings.append(Finding("BASICAUTH-OPENAPI-SCHEME", f"OpenAPI security scheme '{sname}' uses HTTP Basic Auth", "medium", "verified", f"{rel}:{sname}", "Basic Auth lacks built-in MFA, token expiry, or fine-grained scoping.", "Migrate interactive auth to OAuth2/OIDC + PKCE or scoped rotating API tokens over TLS.", "CWE-287", "high"))
    return findings


def scan_file(fpath: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text = fpath.read_text(encoding="utf-8", errors="ignore")
    if fpath.suffix.lower() == ".json":
        try:
            data = json.loads(text)
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                findings.extend(_check_openapi_obj(data, rel))
        except json.JSONDecodeError:
            pass
    elif fpath.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml

            data = yaml.safe_load(text)
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                findings.extend(_check_openapi_obj(data, rel))
        except Exception:
            pass

    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, pat, sev, title in BASIC_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        status="potential",
                        target=f"{rel}:{line_no}",
                        description="Basic Auth transmits reusable static credentials on every request (matched value redacted).",
                        remediation="Use TLS unconditionally and migrate to OIDC/OAuth2, short-lived tokens, or secret-managed keys.",
                        cwe="CWE-287",
                        confidence="high" if rule_id in {"BASICAUTH-HARDCODED-HEADER", "BASICAUTH-URL-USERINFO"} else "medium",
                        evidence={"line": line_no, "value_redacted": True},
                    )
                )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name in {".htaccess", "nginx.conf"} or p.name.startswith(".env"))
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_file(fpath, rel))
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
        metadata={"files_scanned": len(files), "values_redacted": True},
        limitations=["May flag legitimate machine-to-machine Basic Auth over mTLS/TLS or test fixtures."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect HTTP Basic Auth usage in configs, OpenAPI, and source code.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
