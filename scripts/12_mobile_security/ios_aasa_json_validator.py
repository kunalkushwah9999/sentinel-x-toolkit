#!/usr/bin/env python3
"""Validate iOS `apple-app-site-association` (AASA) JSON offline or scoped.

Checks both modern iOS 13+ `applinks.details[].components` and legacy `paths`,
validates `TEAMID.com.example.app` identifiers, flags overly broad `*` / `/*`
Universal Link matches, and reviews `webcredentials` / `activitycontinuation`.

Usage example:
    python3 scripts/12_mobile_security/ios_aasa_json_validator.py --input apple-app-site-association --format json

Limitations & false-positive notes:
- Broad `/*` paths are common for apps that handle all web routes natively; verify
  sensitive admin/OAuth/logout routes are excluded with `exclude: true` / `NOT`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_VIOLATION,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.http_safe import safe_fetch
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "ios_aasa_json_validator"
TOOL_VERSION = "0.1.0"
APPID_RE = re.compile(r"^[A-Z0-9]{10}\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")


def validate_aasa(data: dict[str, Any], target: str, *, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    app_ids: set[str] = set()

    applinks = data.get("applinks")
    if isinstance(applinks, dict):
        details = applinks.get("details")
        if not isinstance(details, list) or not details:
            findings.append(Finding("AASA-EMPTY-DETAILS", "applinks.details is empty or missing", "medium", "verified", target, "Universal Links will not associate with any app.", "Populate `applinks.details`.", "CWE-20", "high"))
        else:
            for idx, entry in enumerate(details, 1):
                loc = f"{target}[applinks#{idx}]"
                if not isinstance(entry, dict):
                    continue
                ids = list(entry.get("appIDs") or [])
                if entry.get("appID"):
                    ids.append(entry["appID"])
                if not ids:
                    findings.append(Finding("AASA-MISSING-APPID", "Detail entry omits appID/appIDs", "medium", "verified", loc, "Entry lacks any target TeamID.BundleID.", "Add `appIDs`.", "CWE-20", "high"))
                for aid in ids:
                    s_aid = str(aid)
                    app_ids.add(s_aid)
                    if not APPID_RE.match(s_aid):
                        findings.append(Finding("AASA-BAD-APPID-FORMAT", f"Unexpected appID format '{s_aid}'", "low", "verified", loc, "Expected 10-char Apple Team ID + reverse-DNS bundle identifier.", "Verify Team ID and Bundle ID.", "CWE-20", "medium"))

                paths = entry.get("paths") or []
                if isinstance(paths, list):
                    if "*" in paths or "/*" in paths:
                        findings.append(Finding("AASA-WILDCARD-PATH", "Legacy applinks `paths` matches '*' / '/*'", "info", "potential", loc, "All routes on the host open in the app unless explicitly excluded (`NOT /admin/*`).", "Exclude sensitive web-only paths or migrate to granular `components`.", "CWE-939", "medium"))
                comps = entry.get("components") or []
                if isinstance(comps, list):
                    for comp in comps:
                        if isinstance(comp, dict) and comp.get("/") in {"*", "/*"} and not comp.get("exclude"):
                            findings.append(Finding("AASA-BROAD-COMPONENT", "Modern applinks component matches wildcard path without exclude", "info", "potential", loc, "All paths may route into the iOS app.", "Scope component `/` rules narrowly and add `exclude: true` for web-only routes.", "CWE-939", "medium"))

    wc = data.get("webcredentials")
    if isinstance(wc, dict):
        wc_apps = wc.get("apps") or []
        for aid in wc_apps:
            app_ids.add(str(aid))
            if not APPID_RE.match(str(aid)):
                findings.append(Finding("AASA-BAD-WEBCRED-APPID", f"Unexpected webcredentials appID '{aid}'", "low", "verified", target, "Expected `TEAMID.bundle.id`.", "Correct `webcredentials.apps`.", "CWE-20", "medium"))

    if not applinks and not wc and not data.get("activitycontinuation"):
        findings.append(Finding("AASA-NO-KNOWN-SECTIONS", "AASA JSON has no applinks, webcredentials, or activitycontinuation sections", "medium", "verified", target, "Document does not match standard Apple Associated Domains schema.", "Verify JSON structure.", "CWE-20", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"app_ids": sorted(app_ids), "has_applinks": isinstance(applinks, dict), "has_webcredentials": isinstance(wc, dict)},
        limitations=["Does not verify HTTPS Content-Type `application/json` or absence of redirects (required by Apple CDN) in offline mode."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate iOS apple-app-site-association JSON offline or scoped.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Local AASA JSON file.")
    group.add_argument("--url", help="Authorized in-scope AASA URL.")
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("AASA file not found: %s", path)
                return EXIT_INPUT_ERROR
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("AASA JSON root must be an object.")
            report = validate_aasa(data, str(path))
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(args.url, scope=scope, category="passive", authorized=args.confirm_authorized, method="GET", timeout=args.timeout)
            data = json.loads(resp.body.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("AASA response must be a JSON object.")
            report = validate_aasa(data, resp.url, mode="active-scoped")
            report.metadata["http_status"] = resp.status
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except (OSError, urllib.error.URLError) as exc:
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
