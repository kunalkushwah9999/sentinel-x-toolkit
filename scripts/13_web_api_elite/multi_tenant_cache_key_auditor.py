#!/usr/bin/env python3
"""Static Redis/Memcached cache-key tenant-isolation & deserialization auditor (CWE-639 / CWE-502).

Inspects Python/JS/TS/Go/Java code using Redis/Memcached/cache APIs:
- Cache keys referencing sensitive per-user/tenant objects (`profile`, `invoice`, `order`,
  `permissions`, `balance`, `settings`, `cart`) that omit `tenant_id`, `org_id`, or `user_id`
- Unsafe `pickle.loads` / `yaml.load` / `Marshal.load` on values fetched from cache

Usage example:
    python3 scripts/13_web_api_elite/multi_tenant_cache_key_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics inspect single lines; global Redis key-prefix middleware is not visible.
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

TOOL_NAME = "multi_tenant_cache_key_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go", ".java"}

CACHE_KEY_RE = re.compile(r"""(?:cache|redis)\.(?:get|set|setex)\s*\(\s*(?:f?['"]([^'"]*(?:profile|invoice|order|permissions?|balance|settings|cart)[^'"]*)['"]|`([^`]*(?:profile|invoice|order|permissions?|balance|settings|cart)[^`]*)`)""", re.I)
TENANT_SCOPE_RE = re.compile(r"(?:tenant|org|workspace|user_?id|userId|account_?id|owner)", re.I)
UNSAFE_CACHE_DESER_RE = re.compile(r"(?:pickle\.loads\s*\(\s*(?:cache|redis)|yaml\.load\s*\(\s*(?:cache|redis))", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        km = CACHE_KEY_RE.search(line)
        if km:
            key_expr = km.group(1) or km.group(2) or ""
            if not TENANT_SCOPE_RE.search(key_expr):
                findings.append(Finding("CACHE-KEY-MISSING-TENANT-SCOPE", f"Cache key '{key_expr}' lacks visible tenant/user namespace", "high", "potential", loc, "Shared global cache keys for user/tenant records risk cross-tenant data leakage (CWE-639).", "Prefix cache keys with `tenant:{tenant_id}:user:{user_id}:...`.", "CWE-639", "medium"))
        if UNSAFE_CACHE_DESER_RE.search(line):
            findings.append(Finding("CACHE-UNSAFE-DESER", "Unsafe pickle/yaml deserialization on cached data", "high", "potential", loc, "Deserializing cache entries with `pickle`/`yaml.load` allows RCE if cache is poisoned (CWE-502).", "Serialize cache payloads as JSON with strict schema validation.", "CWE-502", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static cache-key review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static multi-tenant cache-key isolation and deserialization auditor.")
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
