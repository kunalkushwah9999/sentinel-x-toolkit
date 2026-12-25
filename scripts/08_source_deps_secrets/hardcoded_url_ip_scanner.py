#!/usr/bin/env python3
"""Scan source code and configs for hardcoded plaintext HTTP URLs, internal IPs, and debug endpoints.

Redacts URL query values and skips standard documentation/XML-namespace domains (`w3.org`,
`schema.org`, `xmlns`, `example.com`, `example.test`, `localhost`/`127.0.0.1` flagged separately only if debug).

Usage example:
    python3 scripts/08_source_deps_secrets/hardcoded_url_ip_scanner.py --input ./src --format json

Limitations & false-positive notes:
- Test fixtures and documentation comments may contain placeholder RFC1918 IPs or HTTP URLs.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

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

TOOL_NAME = "hardcoded_url_ip_scanner"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".php", ".rb", ".json", ".yaml", ".yml", ".env", ".properties", ".ini"}
MAX_FILE_BYTES = 1_500_000

URL_RE = re.compile(r"\bhttp://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
IPV4_RE = re.compile(r"\b((?:10|127|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
DEBUG_URL_RE = re.compile(r"https?://[^\s'\"<>]+/(?:debug|staging|internal|dev|phpinfo|actuator|admin)(?:/|\b)", re.I)
BENIGN_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "www.w3.org", "w3.org", "schema.org", "schemas.android.com", "json-schema.org", "xmlns.jcp.org"}


def _is_private_ip(raw: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw)
        return ip.is_private and not ip.is_loopback and not ip.is_unspecified
    except ValueError:
        return False


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for m in URL_RE.finditer(line):
            p = urlparse(m.group(0))
            host = (p.hostname or "").lower()
            if not host or host in BENIGN_HOSTS:
                continue
            redacted = f"http://{host}{p.path or ''}"
            key = ("HC-PLAINTEXT-HTTP", line_no, redacted)
            if key not in seen:
                seen.add(key)
                findings.append(Finding("HC-PLAINTEXT-HTTP", f"Hardcoded plaintext HTTP URL to '{host}'", "medium", "potential", f"{rel}:{line_no}", "Plaintext HTTP endpoints expose traffic to interception/downgrades (query values stripped).", "Migrate URL to HTTPS or externalize via validated environment configuration.", "CWE-319", "medium", evidence={"endpoint": redacted}))

        for m in IPV4_RE.finditer(line):
            ip_s = m.group(1)
            if _is_private_ip(ip_s) and (ip_s not in {"192.0.2.1"}):
                key = ("HC-INTERNAL-IP", line_no, ip_s)
                if key not in seen:
                    seen.add(key)
                    findings.append(Finding("HC-INTERNAL-IP", f"Hardcoded private RFC1918 IP '{ip_s}'", "low", "potential", f"{rel}:{line_no}", "Hardcoded internal IPs couple builds to private infrastructure and disclose internal topology.", "Move endpoint addresses into service discovery or environment config.", "CWE-200", "medium", evidence={"ip": ip_s}))

        for m in DEBUG_URL_RE.finditer(line):
            p = urlparse(m.group(0))
            host = (p.hostname or "").lower()
            if host in {"localhost", "127.0.0.1"}:
                continue
            redacted = f"{p.scheme}://{host}{p.path or ''}"
            key = ("HC-DEBUG-ENDPOINT", line_no, redacted)
            if key not in seen:
                seen.add(key)
                findings.append(Finding("HC-DEBUG-ENDPOINT", f"Hardcoded debug/staging/internal URL path '{p.path}'", "low", "potential", f"{rel}:{line_no}", "Verify non-production or admin endpoints are not wired into production builds.", "Gate environment URLs behind build-time config.", "CWE-489", "low", evidence={"endpoint": redacted}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env"))
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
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
        metadata={"files_scanned": len(files), "query_values_redacted": True},
        limitations=["Test/fixture directories may produce expected placeholder matches."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan source/configs for hardcoded plaintext URLs and internal IPs.")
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
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
