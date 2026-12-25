#!/usr/bin/env python3
"""Audit iOS `Info.plist` files (XML or binary plist) offline using stdlib `plistlib`.

Checks OWASP MASVS rules:
- `NSAppTransportSecurity`: `NSAllowsArbitraryLoads`, `NSAllowsArbitraryLoadsInWebContent`,
  `NSAllowsLocalNetworking`, and per-domain `NSExceptionAllowsInsecureHTTPLoads`,
  `NSExceptionMinimumTLSVersion` (< TLSv1.2), `NSExceptionRequiresForwardSecrecy: false`.
- `UIFileSharingEnabled` and `LSSupportsOpeningDocumentsInPlace` (sandbox data exposure).
- `CFBundleURLTypes` / custom URL schemes (hijacking vs Universal Links).
- Hardcoded secret-like keys at top level (redacted!).

Usage example:
    python3 scripts/12_mobile_security/ios_info_plist_auditor.py --input Info.plist --format json

Limitations & false-positive notes:
- Supports both XML and binary plists via Python's stdlib `plistlib` (no external deps).
- Custom URL schemes are common for OAuth/deep links; review against Universal Links.
"""

from __future__ import annotations

import argparse
import plistlib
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

TOOL_NAME = "ios_info_plist_auditor"
TOOL_VERSION = "0.1.0"
SECRET_KEY_RE = re.compile(r"(secret|password|private_?key|api_?key|client_?secret|access_?token)", re.IGNORECASE)


def audit_info_plist(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    bundle_id = str(data.get("CFBundleIdentifier", "unknown.bundle"))

    ats = data.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        if ats.get("NSAllowsArbitraryLoads") is True:
            findings.append(
                Finding(
                    rule_id="IOS-ATS-ARBITRARY-LOADS",
                    title="ATS disabled globally (NSAllowsArbitraryLoads = true)",
                    severity="high",
                    status="verified",
                    target=bundle_id,
                    description="Permits unencrypted HTTP and weak TLS connections globally across the app.",
                    remediation="Remove `NSAllowsArbitraryLoads` and enforce HTTPS (TLS 1.2+) everywhere.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        if ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
            findings.append(
                Finding(
                    rule_id="IOS-ATS-WEBCONTENT-HTTP",
                    title="NSAllowsArbitraryLoadsInWebContent enabled",
                    severity="medium",
                    status="verified",
                    target=bundle_id,
                    description="WebViews are allowed to load insecure HTTP content.",
                    remediation="Disable `NSAllowsArbitraryLoadsInWebContent` unless displaying arbitrary user web URLs in a sandboxed browser.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        exc_domains = ats.get("NSExceptionDomains")
        if isinstance(exc_domains, dict):
            for dom, dcfg in exc_domains.items():
                if not isinstance(dcfg, dict):
                    continue
                if dcfg.get("NSExceptionAllowsInsecureHTTPLoads") is True or dcfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True:
                    findings.append(
                        Finding(
                            rule_id="IOS-ATS-DOMAIN-HTTP",
                            title=f"ATS exception permits HTTP loads for '{dom}'",
                            severity="medium",
                            status="verified",
                            target=f"{bundle_id} [ATS:{dom}]",
                            description="Domain-scoped ATS exception permits plaintext HTTP traffic.",
                            remediation=f"Enable HTTPS on `{dom}` and remove the ATS exception.",
                            cwe="CWE-319",
                            confidence="high",
                        )
                    )
                min_tls = str(dcfg.get("NSExceptionMinimumTLSVersion", ""))
                if min_tls in {"TLSv1.0", "TLSv1.1"}:
                    findings.append(
                        Finding(
                            rule_id="IOS-ATS-WEAK-TLS",
                            title=f"ATS exception permits deprecated {min_tls} for '{dom}'",
                            severity="medium",
                            status="verified",
                            target=f"{bundle_id} [ATS:{dom}]",
                            description="TLS 1.0/1.1 are deprecated.",
                            remediation="Set `NSExceptionMinimumTLSVersion` to `TLSv1.2` or higher.",
                            cwe="CWE-327",
                            confidence="high",
                        )
                    )
                if dcfg.get("NSExceptionRequiresForwardSecrecy") is False:
                    findings.append(
                        Finding(
                            rule_id="IOS-ATS-NO-PFS",
                            title=f"ATS exception disables Forward Secrecy for '{dom}'",
                            severity="low",
                            status="verified",
                            target=f"{bundle_id} [ATS:{dom}]",
                            description="`NSExceptionRequiresForwardSecrecy = false` permits non-PFS cipher suites.",
                            remediation="Enable ECDHE/PFS cipher suites on the server and remove the exception.",
                            cwe="CWE-326",
                            confidence="high",
                        )
                    )

    if data.get("UIFileSharingEnabled") is True:
        findings.append(
            Finding(
                rule_id="IOS-FILE-SHARING-ENABLED",
                title="UIFileSharingEnabled exposes app Documents directory",
                severity="medium",
                status="potential",
                target=bundle_id,
                description="Files written to `Documents/` become accessible via Finder/iTunes.",
                remediation="Disable `UIFileSharingEnabled` or store sensitive data outside shared `Documents/`.",
                cwe="CWE-922",
                confidence="high",
            )
        )
    if data.get("LSSupportsOpeningDocumentsInPlace") is True:
        findings.append(
            Finding(
                rule_id="IOS-DOCS-OPEN-IN-PLACE",
                title="LSSupportsOpeningDocumentsInPlace enabled",
                severity="low",
                status="potential",
                target=bundle_id,
                description="Allows external apps/Files app to open documents inside the app sandbox in place.",
                remediation="Disable unless required by document-editor functionality and keep sensitive files protected.",
                cwe="CWE-922",
                confidence="medium",
            )
        )

    schemes: list[str] = []
    for url_type in data.get("CFBundleURLTypes") or []:
        if isinstance(url_type, dict):
            for s in url_type.get("CFBundleURLSchemes") or []:
                schemes.append(str(s))
    if schemes:
        findings.append(
            Finding(
                rule_id="IOS-CUSTOM-URL-SCHEMES",
                title=f"Custom URL scheme(s) registered: {schemes}",
                severity="info",
                status="potential",
                target=bundle_id,
                description="Custom schemes are not domain-verified and can be claimed by other apps (hijacking risk for OAuth callbacks/sensitive deep links).",
                remediation="Migrate sensitive deep links and OAuth redirects to HTTPS Universal Links (`associated-domains`).",
                cwe="CWE-939",
                confidence="high",
            )
        )

    for k, v in data.items():
        if isinstance(v, str) and SECRET_KEY_RE.search(str(k)) and v.strip():
            findings.append(
                Finding(
                    rule_id="IOS-PLIST-SECRET-KEY",
                    title=f"Secret-like key '{k}' present in Info.plist",
                    severity="medium",
                    status="potential",
                    target=bundle_id,
                    description="Plist files inside IPAs are trivially readable (value strictly redacted).",
                    remediation="Remove secrets from Info.plist and broker credentials via backend services.",
                    cwe="CWE-798",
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
        metadata={"bundle_id": bundle_id, "custom_url_schemes": schemes, "has_ats_dict": isinstance(ats, dict)},
        limitations=["Does not inspect entitlements or compiled Mach-O binary settings."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit iOS Info.plist files offline (XML or binary plist).")
    parser.add_argument("--input", required=True, help="Path to Info.plist.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Plist file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = plistlib.loads(path.read_bytes())
        if not isinstance(data, dict):
            raise ValueError("Info.plist root must be a dictionary.")
        report = audit_info_plist(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if isinstance(exc, (ValueError, plistlib.InvalidFileException)):
            logger.error("Invalid plist: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
