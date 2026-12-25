#!/usr/bin/env python3
"""Validate Android Digital Asset Links (`/.well-known/assetlinks.json`) offline or scoped.

Checks:
- Root is a non-empty JSON array of statement objects.
- `relation` values (flags unexpected relations or `delegate_permission/common.get_login_creds` review).
- `target.namespace == "android_app"` has valid `package_name` and colon-delimited
  32-byte SHA-256 certificate fingerprints (`AA:BB:...`).
- Detects duplicate `(package_name, fingerprint)` bindings.

Usage example:
    python3 scripts/12_mobile_security/android_assetlinks_json_validator.py --input assetlinks.json --format json

Limitations & false-positive notes:
- Cannot confirm the fingerprint matches the live Play Store signing cert unless
  supplied externally.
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

TOOL_NAME = "android_assetlinks_json_validator"
TOOL_VERSION = "0.1.0"
SHA256_FP_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}$")
PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+$")


def validate_assetlinks(data: Any, target: str, *, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    if not isinstance(data, list) or not data:
        raise ValueError("assetlinks.json must be a non-empty JSON array.")

    findings: list[Finding] = []
    seen_pairs: set[tuple[str, str]] = set()
    android_apps = 0

    for idx, stmt in enumerate(data, 1):
        loc = f"{target}[stmt#{idx}]"
        if not isinstance(stmt, dict):
            findings.append(Finding("ASSETLINKS-MALFORMED-STMT", "Statement entry is not a JSON object", "medium", "verified", loc, "Each Digital Asset Links entry must be an object.", "Fix JSON structure.", "CWE-20", "high"))
            continue
        rels = stmt.get("relation")
        if not isinstance(rels, list) or not rels:
            findings.append(Finding("ASSETLINKS-MISSING-RELATION", "Statement missing 'relation' array", "medium", "verified", loc, "App Links require `delegate_permission/common.handle_all_urls`.", "Add valid `relation` entries.", "CWE-20", "high"))
            rels = []
        tgt = stmt.get("target")
        if not isinstance(tgt, dict):
            findings.append(Finding("ASSETLINKS-MISSING-TARGET", "Statement missing 'target' object", "medium", "verified", loc, "Missing target specification.", "Add `target` object.", "CWE-20", "high"))
            continue
        if tgt.get("namespace") != "android_app":
            continue
        android_apps += 1
        pkg = str(tgt.get("package_name", ""))
        if not PKG_RE.match(pkg):
            findings.append(Finding("ASSETLINKS-INVALID-PACKAGE", f"Invalid Android package_name '{pkg}'", "medium", "verified", loc, "Package name does not match Java reverse-DNS format.", "Correct `target.package_name`.", "CWE-20", "high"))
        fps = tgt.get("sha256_cert_fingerprints")
        if not isinstance(fps, list) or not fps:
            findings.append(Finding("ASSETLINKS-MISSING-FINGERPRINT", f"Missing sha256_cert_fingerprints for '{pkg}'", "high", "verified", loc, "App Links verification fails without certificate SHA-256 fingerprints.", "Add the release signing certificate SHA-256 fingerprint(s).", "CWE-347", "high"))
            continue
        for fp in fps:
            fp_str = str(fp).strip()
            if not SHA256_FP_RE.match(fp_str):
                findings.append(Finding("ASSETLINKS-BAD-FINGERPRINT", f"Malformed SHA-256 fingerprint for '{pkg}'", "high", "verified", loc, f"Fingerprint `{fp_str[:40]}` must be 32 colon-separated hex bytes.", "Export SHA-256 fingerprint using `keytool -list -v`.", "CWE-347", "high"))
            pair = (pkg, fp_str.upper())
            if pair in seen_pairs:
                findings.append(Finding("ASSETLINKS-DUPLICATE-BINDING", f"Duplicate assetlinks binding for '{pkg}'", "info", "verified", loc, "Duplicate package/fingerprint entry detected.", "Deduplicate statements.", "CWE-16", "high"))
            seen_pairs.add(pair)
        if "delegate_permission/common.get_login_creds" in rels:
            findings.append(Finding("ASSETLINKS-CRED-SHARING", f"Credential-sharing relation enabled for '{pkg}'", "info", "potential", loc, "Verify `get_login_creds` is strictly limited to owned production release keys.", "Confirm signing fingerprint belongs exclusively to your organization.", "CWE-284", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"statement_count": len(data), "android_app_statements": android_apps},
        limitations=["Does not verify signing fingerprints against a local APK/keystore automatically."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate Android /.well-known/assetlinks.json offline or scoped.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Local assetlinks.json file.")
    group.add_argument("--url", help="Authorized in-scope assetlinks.json URL.")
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
                logger.error("File not found: %s", path)
                return EXIT_INPUT_ERROR
            data = json.loads(path.read_text(encoding="utf-8"))
            report = validate_assetlinks(data, str(path))
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(args.url, scope=scope, category="passive", authorized=args.confirm_authorized, method="GET", timeout=args.timeout)
            data = json.loads(resp.body.decode("utf-8"))
            report = validate_assetlinks(data, resp.url, mode="active-scoped")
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
