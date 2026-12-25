#!/usr/bin/env python3
"""Inventory and audit Android/iOS deep links, App Links, and Universal Links offline.

Supports:
- Android `AndroidManifest.xml` (`defusedxml`): extracts `BROWSABLE` `intent-filter`
  `<data scheme host pathPrefix>`, flags unverified `https://` links missing
  `android:autoVerify="true"`, plaintext `http://` links, custom schemes, and
  wildcard/root `pathPrefix="/"`.
- iOS `Info.plist` (`plistlib`): extracts `CFBundleURLSchemes`.
- iOS `.entitlements` (`plistlib`): extracts `com.apple.developer.associated-domains`.

Usage example:
    python3 scripts/12_mobile_security/mobile_deeplink_inventory_auditor.py \
        --android AndroidManifest.xml --ios-plist Info.plist --ios-entitlements app.entitlements --format json

Limitations & false-positive notes:
- Cannot verify server-side `assetlinks.json` or `apple-app-site-association` files offline.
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

TOOL_NAME = "mobile_deeplink_inventory_auditor"
TOOL_VERSION = "0.1.0"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _attr(elem: Any, name: str) -> str:
    return elem.attrib.get(ANDROID_NS + name) or elem.attrib.get(f"android:{name}") or ""


def audit_android_links(xml_text: str, target: str, findings: list[Finding], links: list[dict[str, Any]]) -> None:
    from defusedxml import ElementTree as DefusedET

    root = DefusedET.fromstring(xml_text)
    app = root.find("application")
    if app is None:
        return
    for act in [*app.findall("activity"), *app.findall("activity-alias")]:
        name = _attr(act, "name") or "<unnamed>"
        for inf in act.findall("intent-filter"):
            is_browsable = any(_attr(c, "name") == "android.intent.category.BROWSABLE" for c in inf.findall("category"))
            if not is_browsable:
                continue
            auto_verify = _attr(inf, "autoVerify").lower() == "true"
            for data in inf.findall("data"):
                scheme = _attr(data, "scheme").lower()
                host = _attr(data, "host")
                path_prefix = _attr(data, "pathPrefix")
                if not scheme:
                    continue
                links.append({"platform": "android", "component": name, "scheme": scheme, "host": host, "pathPrefix": path_prefix, "autoVerify": auto_verify})
                if scheme == "http":
                    findings.append(
                        Finding(
                            rule_id="DEEPLINK-ANDROID-HTTP",
                            title=f"Plaintext http:// deep link on '{name}'",
                            severity="high",
                            status="verified",
                            target=f"{target} [{name}]",
                            description=f"Accepts unencrypted `http://{host}{path_prefix}` deep links.",
                            remediation="Migrate to `https://` verified Android App Links (`autoVerify=\"true\"`).",
                            cwe="CWE-319",
                            confidence="high",
                        )
                    )
                elif scheme == "https" and not auto_verify:
                    findings.append(
                        Finding(
                            rule_id="DEEPLINK-ANDROID-UNVERIFIED-HTTPS",
                            title=f"HTTPS deep link missing android:autoVerify='true' on '{name}'",
                            severity="medium",
                            status="verified",
                            target=f"{target} [{name}]",
                            description=f"Unverified `https://{host}{path_prefix}` allows chooser hijacking by other apps.",
                            remediation="Add `android:autoVerify=\"true\"` and host `/.well-known/assetlinks.json`.",
                            cwe="CWE-939",
                            confidence="high",
                        )
                    )
                elif scheme not in {"http", "https"}:
                    findings.append(
                        Finding(
                            rule_id="DEEPLINK-ANDROID-CUSTOM-SCHEME",
                            title=f"Custom deep-link scheme '{scheme}://' registered on '{name}'",
                            severity="low",
                            status="potential",
                            target=f"{target} [{name}]",
                            description="Custom schemes cannot be domain-verified and are susceptible to link hijacking.",
                            remediation="Use verified HTTPS App Links for auth callbacks and sensitive actions.",
                            cwe="CWE-939",
                            confidence="high",
                        )
                    )
                if path_prefix == "/":
                    findings.append(
                        Finding(
                            rule_id="DEEPLINK-ANDROID-ROOT-PREFIX",
                            title=f"Overly broad pathPrefix='/' on '{name}'",
                            severity="info",
                            status="potential",
                            target=f"{target} [{name}]",
                            description="Matching the entire host routes every path into this activity.",
                            remediation="Restrict `pathPrefix` to explicit route namespaces.",
                            confidence="medium",
                        )
                    )


def audit_ios_links(plist_bytes: bytes | None, ent_bytes: bytes | None, findings: list[Finding], links: list[dict[str, Any]]) -> None:
    if plist_bytes is not None:
        pl = plistlib.loads(plist_bytes)
        if isinstance(pl, dict):
            for ut in pl.get("CFBundleURLTypes") or []:
                if isinstance(ut, dict):
                    for s in ut.get("CFBundleURLSchemes") or []:
                        scheme = str(s).lower()
                        links.append({"platform": "ios", "kind": "custom_scheme", "scheme": scheme})
                        findings.append(
                            Finding(
                                rule_id="DEEPLINK-IOS-CUSTOM-SCHEME",
                                title=f"iOS custom URL scheme '{scheme}://' registered",
                                severity="low",
                                status="potential",
                                target=f"ios:{scheme}://",
                                description="Any app may claim the same custom URL scheme.",
                                remediation="Prefer HTTPS Universal Links for sensitive flows (OAuth, password reset).",
                                cwe="CWE-939",
                                confidence="high",
                            )
                        )
    if ent_bytes is not None:
        ent = plistlib.loads(ent_bytes)
        if isinstance(ent, dict):
            for dom in ent.get("com.apple.developer.associated-domains") or []:
                s = str(dom)
                links.append({"platform": "ios", "kind": "associated_domain", "value": s})
                if "*" in s:
                    findings.append(
                        Finding(
                            rule_id="DEEPLINK-IOS-ASSOC-WILDCARD",
                            title=f"Wildcard Universal Link domain '{s}'",
                            severity="low",
                            status="potential",
                            target=f"ios:{s}",
                            description="Wildcard associated domains broaden trust across subdomains.",
                            remediation="Use explicit hostnames and validate hosted AASA JSON.",
                            cwe="CWE-939",
                            confidence="medium",
                        )
                    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Android/iOS deep links and App/Universal Links offline.")
    parser.add_argument("--android", help="Decoded AndroidManifest.xml path.")
    parser.add_argument("--ios-plist", help="iOS Info.plist path.")
    parser.add_argument("--ios-entitlements", help="iOS .entitlements plist path.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    if not any((args.android, args.ios_plist, args.ios_entitlements)):
        logger.error("Provide at least one of --android, --ios-plist, or --ios-entitlements.")
        return EXIT_INPUT_ERROR

    started = utc_now_iso()
    findings: list[Finding] = []
    links: list[dict[str, Any]] = []
    try:
        if args.android:
            ap = Path(args.android)
            if not ap.is_file():
                logger.error("AndroidManifest not found: %s", ap)
                return EXIT_INPUT_ERROR
            audit_android_links(ap.read_text(encoding="utf-8"), str(ap), findings, links)
        plist_b = Path(args.ios_plist).read_bytes() if args.ios_plist else None
        ent_b = Path(args.ios_entitlements).read_bytes() if args.ios_entitlements else None
        if args.ios_plist and not Path(args.ios_plist).is_file():
            logger.error("Info.plist not found: %s", args.ios_plist)
            return EXIT_INPUT_ERROR
        if args.ios_entitlements and not Path(args.ios_entitlements).is_file():
            logger.error("Entitlements file not found: %s", args.ios_entitlements)
            return EXIT_INPUT_ERROR
        audit_ios_links(plist_b, ent_b, findings, links)
        report = ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode="passive-offline",
            target="mobile-deeplinks",
            started_at=started,
            finished_at=utc_now_iso(),
            findings=findings,
            metadata={"deeplink_count": len(links), "deeplinks": links},
            limitations=["Verify hosted `assetlinks.json` and `apple-app-site-association` files separately."],
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if type(exc).__name__ in {"ParseError", "DefusedXmlException", "EntitiesForbidden", "DTDForbidden", "ExternalReferenceForbidden", "ValueError", "InvalidFileException"}:
            logger.error("Invalid/unsafe input: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
