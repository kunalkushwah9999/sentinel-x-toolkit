#!/usr/bin/env python3
"""Audit cross-platform React Native / Expo (`app.json`) and Flutter (`pubspec.yaml`) configs.

Checks:
- Expo/RN `app.json`: `expo.ios.infoPlist.NSAppTransportSecurity.NSAllowsArbitraryLoads`,
  `expo.android.usesCleartextTraffic`, broad `android.permissions`, custom `scheme`,
  and secret-like keys inside `expo.extra` (values strictly redacted!).
- Flutter `pubspec.yaml`: `any` / unpinned / `http://` git dependencies.

Usage example:
    python3 scripts/12_mobile_security/react_native_flutter_config_auditor.py --input app.json --format json

Limitations & false-positive notes:
- Public client config values inside `expo.extra` (like non-secret feature flags)
  are expected; secret-like key names trigger `potential` review alerts only.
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

TOOL_NAME = "react_native_flutter_config_auditor"
TOOL_VERSION = "0.1.0"
SECRET_KEY_RE = re.compile(r"(secret|password|private_?key|api_?secret|client_?secret|token|service_role)", re.IGNORECASE)
RISKY_ANDROID_PERMS = {"READ_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG", "MANAGE_EXTERNAL_STORAGE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"}


def audit_expo_app_json(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    expo = data.get("expo") if isinstance(data.get("expo"), dict) else data
    findings: list[Finding] = []

    ios_plist = ((expo.get("ios") or {}).get("infoPlist")) or {}
    if isinstance(ios_plist, dict):
        ats = ios_plist.get("NSAppTransportSecurity") or {}
        if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
            findings.append(Finding("RN-IOS-ATS-DISABLED", "Expo iOS config disables ATS (NSAllowsArbitraryLoads = true)", "high", "verified", target, "Allows insecure HTTP traffic globally on iOS.", "Remove `NSAllowsArbitraryLoads` and enforce HTTPS.", "CWE-319", "high"))

    android = expo.get("android") or {}
    if isinstance(android, dict):
        if android.get("usesCleartextTraffic") is True:
            findings.append(Finding("RN-ANDROID-CLEARTEXT", "Expo Android config enables usesCleartextTraffic", "high", "verified", target, "Allows plaintext HTTP requests on Android.", "Set `usesCleartextTraffic: false`.", "CWE-319", "high"))
        if android.get("allowBackup") is True:
            findings.append(Finding("RN-ANDROID-ALLOW-BACKUP", "Expo Android config enables allowBackup", "medium", "verified", target, "Allows app backup extraction.", "Set `allowBackup: false` unless explicitly needed.", "CWE-530", "high"))
        for p in android.get("permissions") or []:
            pname = str(p).rsplit(".", 1)[-1]
            if pname in RISKY_ANDROID_PERMS:
                findings.append(Finding("RN-ANDROID-HIGH-PERM", f"High-sensitivity Android permission requested: '{pname}'", "info", "verified", target, "Verify least-privilege justification and Play policy compliance.", "Remove unused permissions.", "CWE-250", "high"))

    extra = expo.get("extra") or {}
    if isinstance(extra, dict):
        for k, v in extra.items():
            if SECRET_KEY_RE.search(str(k)) and v:
                findings.append(Finding("RN-EXTRA-SECRET-KEY", f"Secret-like key '{k}' in bundled expo.extra", "high", "potential", target, "Values in `expo.extra` are embedded inside JS bundles and readable by users (value redacted).", "Move secrets to backend APIs; never ship secrets in mobile clients.", "CWE-798", "medium"))

    if expo.get("scheme"):
        findings.append(Finding("RN-CUSTOM-SCHEME", f"Custom deep-link scheme '{expo['scheme']}://' configured", "info", "potential", target, "Custom schemes are not domain-verified.", "Prefer verified App Links / Universal Links for sensitive auth flows.", "CWE-939", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"framework": "react-native-expo", "secrets_redacted": True}, limitations=["Does not inspect native `android/` or `ios/` generated folders directly."])


def audit_flutter_pubspec(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    dep_count = 0
    for section in ("dependencies", "dev_dependencies"):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for pkg, spec in block.items():
            dep_count += 1
            if spec is None or str(spec).strip().lower() == "any":
                findings.append(Finding("FLUTTER-UNPINNED-DEP", f"Flutter dependency '{pkg}' uses 'any' or unconstrained version", "low", "verified", f"{target} [{section}]", "Unconstrained dependency pulls arbitrary versions.", "Pin version constraint and commit `pubspec.lock`.", "CWE-1104", "high"))
            elif isinstance(spec, dict) and isinstance(spec.get("git"), dict):
                gurl = str(spec["git"].get("url", ""))
                if gurl.lower().startswith("http://"):
                    findings.append(Finding("FLUTTER-HTTP-GIT-DEP", f"Flutter git dependency '{pkg}' uses plaintext HTTP", "high", "verified", f"{target} [{section}]", f"URL `{gurl}` lacks TLS.", "Use `https://` and pin `ref:` to a commit SHA.", "CWE-319", "high"))
                if not spec["git"].get("ref"):
                    findings.append(Finding("FLUTTER-UNPINNED-GIT-DEP", f"Flutter git dependency '{pkg}' omits 'ref' pin", "medium", "verified", f"{target} [{section}]", "Tracks default mutable branch.", "Pin `ref:` to an immutable tag or commit SHA.", "CWE-829", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"framework": "flutter", "dependency_count": dep_count}, limitations=["Does not scan Dart source files or `pubspec.lock` hashes."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit React Native/Expo app.json and Flutter pubspec.yaml offline.")
    parser.add_argument("--input", required=True, help="Path to app.json or pubspec.yaml.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Config file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        if path.suffix.lower() in {".yaml", ".yml"}:
            import yaml

            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("pubspec.yaml root must be a YAML mapping.")
            report = audit_flutter_pubspec(data, str(path))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("app.json root must be a JSON object.")
            report = audit_expo_app_json(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
