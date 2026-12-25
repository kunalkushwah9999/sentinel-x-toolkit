#!/usr/bin/env python3
"""Offline auditor for exposed sensitive well-known/metadata paths inside HAR/CSV/JSON logs.

ZERO live probing — reviews your own exported HAR or scan CSV/JSON logs to catch HTTP `200`
responses on sensitive paths (`/.env`, `/.git/HEAD`, `/actuator/env`, `/phpinfo.php`,
`/server-status`, `/wp-config.php.bak`, `/.DS_Store`, `/backup.sql`, `/swagger.json`, `/debug/pprof`).

Usage example:
    python3 scripts/13_web_api_elite/well_known_exposure_catalog_auditor.py --input session.har --format json

Limitations & false-positive notes:
- SPA catch-all routes often return HTTP `200` with `text/html` fallback shells for unknown paths;
  verify MIME/content type (flagged as `potential` when `text/html` on non-HTML paths!).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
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

TOOL_NAME = "well_known_exposure_catalog_auditor"
TOOL_VERSION = "0.1.0"
SENSITIVE_PATHS: dict[str, tuple[str, str]] = {
    "/.env": ("critical", "Environment file exposure"),
    "/.git/head": ("critical", "Git repository metadata exposure"),
    "/actuator/env": ("critical", "Spring Actuator env endpoint exposure"),
    "/actuator/heapdump": ("critical", "Spring Actuator heapdump exposure"),
    "/phpinfo.php": ("medium", "PHP phpinfo diagnostics exposure"),
    "/server-status": ("medium", "Apache server-status exposure"),
    "/wp-config.php.bak": ("critical", "WordPress config backup exposure"),
    "/.ds_store": ("low", "macOS .DS_Store directory metadata exposure"),
    "/backup.sql": ("critical", "SQL database backup exposure"),
    "/debug/pprof": ("medium", "Go pprof profiling exposure"),
    "/swagger.json": ("low", "OpenAPI documentation exposure (review sensitivity)"),
}


def audit_entries(entries: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for e in entries:
        url = str(e.get("url") or "")
        status = int(e.get("status") or 0)
        ctype = str(e.get("content_type") or "").lower()
        if status != 200:
            continue
        p = urlparse(url)
        pl = (p.path or "").lower()
        for sp, (sev, desc) in SENSITIVE_PATHS.items():
            if pl == sp or pl.endswith(sp):
                is_spa_shell = "text/html" in ctype and sp not in {"/phpinfo.php", "/server-status", "/debug/pprof"}
                eff_status = "potential" if is_spa_shell else "verified"
                eff_sev = "info" if is_spa_shell else sev
                findings.append(Finding("EXPOSURE-SENSITIVE-PATH-200", f"{desc} ({sp} returned HTTP 200)", eff_sev, eff_status, f"{p.hostname}{p.path}", "Possible exposed sensitive file/endpoint recorded in offline logs" + (" (HTML content-type suggests possible SPA fallback)." if is_spa_shell else "."), "Deny public access at reverse-proxy/webroot layer and rotate any exposed credentials.", "CWE-538", "low" if is_spa_shell else "high", evidence={"status": status, "spa_fallback_hint": is_spa_shell}))
                break
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-exposure-audit", target, started, utc_now_iso(), findings, {"entries_reviewed": len(entries), "values_redacted": True}, ["Offline capture/log audit only; zero live path probing performed."])


def _load(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance((data.get("log") or {}).get("entries"), list):
        out = []
        for e in data["log"]["entries"]:
            req = e.get("request") or {}
            resp = e.get("response") or {}
            ct = ((resp.get("content") or {}).get("mimeType")) or ""
            out.append({"url": req.get("url", ""), "status": resp.get("status", 0), "content_type": ct})
        return out
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    raise ValueError("Expected HAR JSON or list of {url, status, content_type} objects.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit offline HAR/JSON logs for HTTP 200 sensitive metadata paths.")
    parser.add_argument("--input", required=True, help="HAR or JSON log file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_entries(_load(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
