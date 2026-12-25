#!/usr/bin/env python3
"""Static Nginx off-by-slash alias traversal & header-inheritance auditor (CWE-22 / CWE-693).

Detects classic high-severity Nginx misconfigurations offline:
- Off-by-slash `location /static { alias /var/www/static/; }` (missing trailing `/` on location
  paired with trailing `/` on `alias` -> classic parent-directory traversal!)
- `merge_slashes off;` (breaks path-normalization ACL assumptions!)
- `autoindex on;` (directory listing disclosure!)
- Nested `location` block calling `add_header` (silently clears server-level security headers!)

Usage example:
    python3 scripts/13_web_api_elite/nginx_location_alias_traversal_auditor.py --input nginx.conf --format json

Limitations & false-positive notes:
- Brace-block heuristic covers standard single-file Nginx configs; resolve `include` files manually.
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

TOOL_NAME = "nginx_location_alias_traversal_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
LOC_BLOCK_RE = re.compile(r"location\s+(/[^{\s]*)\s*\{([^}]*)\}", re.S)


def scan_nginx(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"^\s*merge_slashes\s+off\s*;", content, re.M | re.I):
        findings.append(Finding("NGINX-MERGE-SLASHES-OFF", "Nginx disables merge_slashes", "medium", "verified", rel, "Disabling `merge_slashes` can bypass path-based ACL/cache rules.", "Keep `merge_slashes on` (default) unless explicitly required.", "CWE-22", "high"))
    if re.search(r"^\s*autoindex\s+on\s*;", content, re.M | re.I):
        findings.append(Finding("NGINX-AUTOINDEX-ON", "Nginx autoindex on exposes directory listings", "medium", "verified", rel, "Directory listings expose internal files and backups.", "Set `autoindex off;`.", "CWE-548", "high"))
    server_has_add_hdr = bool(re.search(r"^\s*add_header\s+", content, re.M))
    for m in LOC_BLOCK_RE.finditer(content):
        loc_path, body = m.group(1), m.group(2)
        ln = content[:m.start()].count("\n") + 1
        am = re.search(r"\balias\s+([^;\s]+)\s*;", body)
        if am:
            alias_path = am.group(1)
            if not loc_path.endswith("/") and alias_path.endswith("/"):
                findings.append(Finding("NGINX-ALIAS-OFF-BY-SLASH", f"Off-by-slash alias traversal: location '{loc_path}' -> alias '{alias_path}'", "high", "verified", f"{rel}:{ln}", "Missing trailing `/` on `location` paired with trailing `/` on `alias` exposes parent directory files (e.g., `/static../`).", f"Add trailing slash: `location {loc_path}/ {{ alias {alias_path}; }}`.", "CWE-22", "high"))
        if server_has_add_hdr and re.search(r"\badd_header\s+", body):
            findings.append(Finding("NGINX-ADD-HEADER-SHADOWING", f"location '{loc_path}' defines add_header (overrides inherited security headers)", "low", "potential", f"{rel}:{ln}", "In Nginx, any `add_header` inside a `location` drops ALL parent-block `add_header` directives.", "Include shared security-header snippets inside every `location` defining `add_header`.", "CWE-693", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in {".conf", ".nginx"}
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_nginx(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-nginx", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Single-file Nginx directive audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Nginx off-by-slash alias traversal and header-shadowing auditor.")
    parser.add_argument("--input", required=True, help="Nginx config file or directory.")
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
