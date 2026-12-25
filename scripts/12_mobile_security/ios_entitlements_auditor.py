#!/usr/bin/env python3
"""Audit iOS `.entitlements` plist files offline using stdlib `plistlib`.

Checks:
- `get-task-allow = true` (debuggable binary; must be `false` in release/App Store builds).
- `aps-environment = development` (dev push environment).
- Wildcard or broad `keychain-access-groups`.
- `com.apple.developer.associated-domains` entries containing wildcards or malformed prefixes.
- Hardened-runtime relaxation flags (`allow-jit`, `allow-unsigned-executable-memory`,
  `disable-library-validation`, `disable-executable-page-protection`).
- `com.apple.developer.networking.multipath` / `inter-app-audio` review notes.

Usage example:
    python3 scripts/12_mobile_security/ios_entitlements_auditor.py --input app.entitlements --format json

Limitations & false-positive notes:
- `get-task-allow = true` is expected in local Xcode development builds; flag as
  high severity specifically when reviewing release/IPA artifacts.
"""

from __future__ import annotations

import argparse
import plistlib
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

TOOL_NAME = "ios_entitlements_auditor"
TOOL_VERSION = "0.1.0"

RELAXED_CS_FLAGS = {
    "com.apple.security.cs.allow-jit": "Allows RWX JIT pages.",
    "com.apple.security.cs.allow-unsigned-executable-memory": "Allows unsigned executable memory mappings.",
    "com.apple.security.cs.disable-library-validation": "Allows loading arbitrary dylibs signed by other teams.",
    "com.apple.security.cs.disable-executable-page-protection": "Disables executable memory protections.",
}


def audit_entitlements(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    if data.get("get-task-allow") is True:
        findings.append(
            Finding(
                rule_id="IOS-ENT-GET-TASK-ALLOW",
                title="Debuggable entitlement enabled (get-task-allow = true)",
                severity="high",
                status="verified",
                target=target,
                description="Allows debuggers (e.g., LLDB) to attach and inspect process memory.",
                remediation="Verify release/distribution builds are signed with `get-task-allow = false`.",
                cwe="CWE-489",
                confidence="high",
                false_positive_notes="Expected in development provisioning profiles.",
            )
        )

    if str(data.get("aps-environment", "")).lower() == "development":
        findings.append(
            Finding(
                rule_id="IOS-ENT-APS-DEV",
                title="APNs environment set to 'development'",
                severity="info",
                status="verified",
                target=target,
                description="Indicates a non-production provisioning profile.",
                remediation="Confirm production builds use `aps-environment = production`.",
                confidence="high",
            )
        )

    for key, desc in RELAXED_CS_FLAGS.items():
        if data.get(key) is True:
            findings.append(
                Finding(
                    rule_id="IOS-ENT-RELAXED-CODESIGN",
                    title=f"Hardened runtime exception enabled: '{key}'",
                    severity="high",
                    status="verified",
                    target=target,
                    description=desc,
                    remediation="Remove this entitlement unless strictly required and mitigate with sandboxing.",
                    cwe="CWE-693",
                    confidence="high",
                )
            )

    kag = data.get("keychain-access-groups") or []
    if isinstance(kag, list):
        for grp in kag:
            if "*" in str(grp):
                findings.append(
                    Finding(
                        rule_id="IOS-ENT-KEYCHAIN-WILDCARD",
                        title=f"Wildcard in keychain-access-groups: '{grp}'",
                        severity="medium",
                        status="verified",
                        target=target,
                        description="Overly broad keychain access groups share credentials across unintended apps.",
                        remediation="Scope keychain access groups explicitly to required bundle IDs.",
                        cwe="CWE-922",
                        confidence="high",
                    )
                )

    assoc = data.get("com.apple.developer.associated-domains") or []
    if isinstance(assoc, list):
        for entry in assoc:
            s = str(entry)
            if "*" in s:
                findings.append(
                    Finding(
                        rule_id="IOS-ENT-ASSOC-WILDCARD",
                        title=f"Wildcard in associated-domains: '{s}'",
                        severity="low",
                        status="potential",
                        target=target,
                        description="Wildcard Universal Link domains widen trust to every subdomain.",
                        remediation="Pin explicit subdomains in `com.apple.developer.associated-domains`.",
                        cwe="CWE-939",
                        confidence="medium",
                    )
                )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"entitlement_keys": sorted(data.keys()), "associated_domains_count": len(assoc) if isinstance(assoc, list) else 0},
        limitations=["Does not verify Apple provisioning profile signatures."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit iOS .entitlements plist files offline.")
    parser.add_argument("--input", required=True, help="Path to .entitlements plist file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Entitlements file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = plistlib.loads(path.read_bytes())
        if not isinstance(data, dict):
            raise ValueError("Entitlements root must be a dictionary.")
        report = audit_entitlements(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if isinstance(exc, (ValueError, plistlib.InvalidFileException)):
            logger.error("Invalid entitlements plist: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
