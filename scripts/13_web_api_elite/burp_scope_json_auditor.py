#!/usr/bin/env python3
"""Offline Burp Suite Target Scope JSON auditor (prevents accidental out-of-scope drift!).

Audits Burp `target.scope` JSON files (`include` / `exclude` rule arrays):
- Flags overly broad host regexes (`.*`, `.+`, unescaped `.` before TLD, missing `^`/`$` anchors!)
- Flags HTTP-protocol rules where HTTPS-only should be pinned
- Flags missing `exclude` entries for destructive/session-killing paths (`/logout`, `/delete`, `/billing`)
- Optionally emits a normalized DRAFT note reminding operators that a scope JSON never grants
  authorization without written client/program approval!

Usage example:
    python3 scripts/13_web_api_elite/burp_scope_json_auditor.py --input burp_scope.json --format json

Limitations & false-positive notes:
- Offline configuration audit only; never authorizes or initiates network requests.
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

TOOL_NAME = "burp_scope_json_auditor"
TOOL_VERSION = "0.1.0"
RECOMMENDED_EXCLUDES = ("logout", "signout", "delete", "unsubscribe")


def audit_scope(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    scope_obj = ((data.get("target") or {}).get("scope")) if "target" in data else data.get("scope", data)
    if not isinstance(scope_obj, dict) or "include" not in scope_obj:
        raise ValueError("Expected Burp scope JSON containing 'include' rules.")
    includes = scope_obj.get("include") or []
    excludes = scope_obj.get("exclude") or []
    findings: list[Finding] = []

    for idx, rule in enumerate(includes, 1):
        if not isinstance(rule, dict) or rule.get("enabled") is False:
            continue
        host = str(rule.get("host") or "")
        proto = str(rule.get("protocol") or "any").lower()
        if host in {"", ".*", "^.*$", ".+", "^.+$"}:
            findings.append(Finding("BURP-SCOPE-WILDCARD-ALL", f"Include rule #{idx} matches arbitrary hosts ('{host}')", "critical", "verified", f"include[{idx}]", "Over-broad host regex risks sweeping unrelated third-party domains into scope.", "Anchor exact approved hosts/subdomains (e.g., `^api\\.example\\.test$`).", "CWE-284", "high"))
        else:
            if not (host.startswith("^") and host.endswith("$")):
                findings.append(Finding("BURP-SCOPE-UNANCHORED-HOST", f"Include rule #{idx} host regex '{host}' lacks ^...$ anchors", "high", "verified", f"include[{idx}]", "Unanchored regex `example\\.com` also matches `example.com.evil.test`.", "Anchor with `^` and `$` and escape literal dots (`\\.`).", "CWE-185", "high"))
            if re.search(r"(?<!\\)\.[a-z]{2,}", host):
                findings.append(Finding("BURP-SCOPE-UNESCAPED-DOT", f"Include rule #{idx} host '{host}' has unescaped regex dot", "medium", "verified", f"include[{idx}]", "Unescaped `.` matches any character (e.g., `exampleXcom`).", "Escape literal dots as `\\.`.", "CWE-185", "high"))
        if proto == "http":
            findings.append(Finding("BURP-SCOPE-HTTP-ONLY", f"Include rule #{idx} specifies plaintext HTTP", "low", "verified", f"include[{idx}]", "Confirm HTTP is explicitly in scope; prefer HTTPS-only rules.", "Pin protocol to `https` unless plaintext testing is specifically authorized.", "CWE-319", "medium"))

    excl_blob = json.dumps(excludes).lower()
    missing_excl = [tok for tok in RECOMMENDED_EXCLUDES if tok not in excl_blob]
    if missing_excl:
        findings.append(Finding("BURP-SCOPE-MISSING-SAFETY-EXCLUDES", f"Exclude list omits common safety paths: {missing_excl}", "medium", "potential", "exclude", "Excluding logout/delete/unsubscribe prevents accidental state changes or broken sessions.", "Add explicit `exclude` rules for destructive/session-terminating endpoints.", "CWE-284", "medium", evidence={"missing_keywords": missing_excl}))

    return ToolReport(
        TOOL_NAME,
        TOOL_VERSION,
        "offline-burp-scope",
        target,
        started,
        utc_now_iso(),
        findings,
        {
            "include_count": len(includes),
            "exclude_count": len(excludes),
            "authorization_notice": "A scope JSON file does NOT by itself establish authorization; verify written approval or live program policy before testing.",
        },
        ["Offline configuration audit only; zero network traffic generated."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Burp Suite Target Scope JSON rules for over-broad regexes.")
    parser.add_argument("--input", required=True, help="Burp Suite scope JSON file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Scope file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_scope(json.loads(path.read_text(encoding="utf-8")), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid Burp scope JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
