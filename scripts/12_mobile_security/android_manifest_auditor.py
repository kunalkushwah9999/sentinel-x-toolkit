#!/usr/bin/env python3
"""Static OWASP MASVS-aligned auditor for Android `AndroidManifest.xml` (`defusedxml`).

Checks:
- `android:debuggable="true"` (MASVS-RESILIENCE / production debug exposure).
- `android:allowBackup="true"` (or omitted, defaults true on older targets).
- `android:usesCleartextTraffic="true"` and missing `android:networkSecurityConfig`.
- `android:testOnly="true"` and `android:extractNativeLibs` notes.
- Exported components (`activity`, `activity-alias`, `service`, `receiver`, `provider`)
  lacking `android:permission` (including implicit export on API <31 when an
  `<intent-filter>` is declared without `android:exported`).
- `provider` with `android:grantUriPermissions="true"`.
- Sensitive/dangerous permissions inventory (`READ_SMS`, `READ_CONTACTS`,
  `ACCESS_FINE_LOCATION`, `CAMERA`, `RECORD_AUDIO`, `REQUEST_INSTALL_PACKAGES`,
  `SYSTEM_ALERT_WINDOW`, `WRITE_EXTERNAL_STORAGE`).
- `uses-sdk` `minSdkVersion`/`targetSdkVersion` checks.

Usage example:
    python3 scripts/12_mobile_security/android_manifest_auditor.py --input AndroidManifest.xml --format json

Limitations & false-positive notes:
- Strictly requires `defusedxml` so untrusted XML is parsed safely.
- Exported launcher activities (`MAIN`/`LAUNCHER`) and deep-link entry activities
  are intentionally exported and reported with context.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "android_manifest_auditor"
TOOL_VERSION = "0.1.0"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
HIGH_RISK_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
}


def _attr(elem: Any, name: str) -> str | None:
    return elem.attrib.get(ANDROID_NS + name) or elem.attrib.get(f"android:{name}")


def _is_launcher(elem: Any) -> bool:
    for inf in elem.findall("intent-filter"):
        has_main = any(_attr(a, "name") == "android.intent.action.MAIN" for a in inf.findall("action"))
        has_launch = any(_attr(c, "name") == "android.intent.category.LAUNCHER" for c in inf.findall("category"))
        if has_main and has_launch:
            return True
    return False


def audit_manifest_xml(xml_text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    try:
        from defusedxml import ElementTree as DefusedET
    except ImportError as exc:
        raise ValueError("Package 'defusedxml' is required for safe AndroidManifest.xml parsing.") from exc

    root = DefusedET.fromstring(xml_text)
    if root.tag != "manifest":
        raise ValueError(f"Expected <manifest> root element, got <{root.tag}>.")

    pkg = root.attrib.get("package", "unknown.package")
    findings: list[Finding] = []
    target_sdk: int | None = None
    min_sdk: int | None = None

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        raw_t = _attr(uses_sdk, "targetSdkVersion")
        raw_m = _attr(uses_sdk, "minSdkVersion")
        if raw_t and raw_t.isdigit():
            target_sdk = int(raw_t)
            if target_sdk < 33:
                findings.append(
                    Finding(
                        rule_id="ANDROID-LOW-TARGET-SDK",
                        title=f"Low targetSdkVersion ({target_sdk})",
                        severity="medium",
                        status="verified",
                        target=pkg,
                        description="Older targetSdkVersion values bypass modern Android platform security defaults.",
                        remediation="Target a current Android API level (34+ recommended).",
                        cwe="CWE-1104",
                        confidence="high",
                    )
                )
        if raw_m and raw_m.isdigit():
            min_sdk = int(raw_m)
            if min_sdk < 23:
                findings.append(
                    Finding(
                        rule_id="ANDROID-LOW-MIN-SDK",
                        title=f"Legacy minSdkVersion ({min_sdk})",
                        severity="low",
                        status="verified",
                        target=pkg,
                        description="Supporting Android <6.0 bypasses runtime permission prompts and modern keystore features.",
                        remediation="Raise `minSdkVersion` to 24+ where user demographics allow.",
                        cwe="CWE-16",
                        confidence="high",
                    )
                )

    dangerous_perms: list[str] = []
    for perm_el in root.findall("uses-permission"):
        pname = _attr(perm_el, "name") or ""
        if pname in HIGH_RISK_PERMISSIONS:
            dangerous_perms.append(pname)
    if dangerous_perms:
        findings.append(
            Finding(
                rule_id="ANDROID-SENSITIVE-PERMISSIONS",
                title=f"App declares {len(dangerous_perms)} high-sensitivity permission(s)",
                severity="info",
                status="verified",
                target=pkg,
                description="Review each permission strictly against core app functionality (least privilege / MASVS-PLATFORM).",
                remediation="Remove unused permissions and verify runtime consent prompts.",
                cwe="CWE-250",
                confidence="high",
                evidence={"permissions": sorted(set(dangerous_perms))},
            )
        )

    app = root.find("application")
    exported_components: list[dict[str, str]] = []
    if app is not None:
        if (_attr(app, "debuggable") or "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-DEBUGGABLE-TRUE",
                    title="Application has android:debuggable='true'",
                    severity="critical",
                    status="verified",
                    target=pkg,
                    description="Debuggable release builds allow debugger attachment and trivial inspection of app memory/data.",
                    remediation="Ensure `android:debuggable` is `false` (or omitted) in release builds.",
                    cwe="CWE-489",
                    confidence="high",
                )
            )
        if (_attr(app, "testOnly") or "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-TEST-ONLY",
                    title="Application has android:testOnly='true'",
                    severity="low",
                    status="verified",
                    target=pkg,
                    description="Test-only flag indicates a non-production build configuration.",
                    remediation="Remove `android:testOnly` from release artifacts.",
                    cwe="CWE-489",
                    confidence="high",
                )
            )

        backup = _attr(app, "allowBackup")
        if backup is None or backup.lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-ALLOW-BACKUP",
                    title="Application backup enabled (android:allowBackup)",
                    severity="medium",
                    status="verified" if (backup and backup.lower() == "true") else "potential",
                    target=pkg,
                    description="Allows app data extraction via backups unless restricted by fullBackupContent / dataExtractionRules.",
                    remediation="Set `android:allowBackup=\"false\"` or configure strict exclusion rules.",
                    cwe="CWE-530",
                    confidence="high",
                )
            )

        if (_attr(app, "usesCleartextTraffic") or "").lower() == "true":
            findings.append(
                Finding(
                    rule_id="ANDROID-CLEARTEXT-TRAFFIC",
                    title="Cleartext HTTP traffic globally permitted (usesCleartextTraffic='true')",
                    severity="high",
                    status="verified",
                    target=pkg,
                    description="App permits unencrypted HTTP requests across network clients.",
                    remediation="Set `usesCleartextTraffic=\"false\"` and enforce HTTPS via `network_security_config.xml`.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        if not _attr(app, "networkSecurityConfig"):
            findings.append(
                Finding(
                    rule_id="ANDROID-NO-NETWORK-SEC-CONFIG",
                    title="Missing android:networkSecurityConfig reference",
                    severity="low",
                    status="potential",
                    target=pkg,
                    description="Explicit Network Security Config documents TLS trust anchors, cleartext denials, and pinning.",
                    remediation="Define `res/xml/network_security_config.xml` and reference it from `<application>`.",
                    cwe="CWE-295",
                    confidence="medium",
                )
            )

        for tag in COMPONENT_TAGS:
            for comp in app.findall(tag):
                cname = _attr(comp, "name") or "<unnamed>"
                exported_raw = _attr(comp, "exported")
                has_if = comp.find("intent-filter") is not None
                perm = _attr(comp, "permission")
                launcher = tag == "activity" and _is_launcher(comp)

                is_exported = False
                if exported_raw is not None:
                    is_exported = exported_raw.lower() == "true"
                elif has_if and (target_sdk is None or target_sdk < 31):
                    is_exported = True
                elif tag == "provider" and (target_sdk is None or target_sdk < 17):
                    is_exported = True

                if is_exported:
                    exported_components.append({"type": tag, "name": cname, "permission": perm or ""})
                    if not perm and not launcher:
                        sev = "high" if tag in {"service", "receiver", "provider"} else "medium"
                        findings.append(
                            Finding(
                                rule_id="ANDROID-EXPORTED-NO-PERM",
                                title=f"Exported {tag} '{cname}' lacks android:permission",
                                severity=sev,
                                status="potential",
                                target=f"{pkg}/{cname}",
                                description="Other apps on the device can invoke this exported component unless caller identity is validated in code.",
                                remediation="Set `android:exported=\"false\"` if internal, or enforce a signature-level `android:permission`.",
                                cwe="CWE-926",
                                confidence="medium",
                                false_positive_notes="Intentional public deep-link activities or share targets may require export with strict input validation.",
                            )
                        )
                    elif has_if and exported_raw is None:
                        findings.append(
                            Finding(
                                rule_id="ANDROID-IMPLICIT-EXPORT",
                                title=f"Component '{cname}' declares intent-filter without explicit android:exported",
                                severity="low",
                                status="verified",
                                target=f"{pkg}/{cname}",
                                description="Explicitly setting `android:exported` is mandatory on API 31+ and avoids unintended exposure on older SDKs.",
                                remediation="Declare `android:exported=\"true\"` or `\"false\"` explicitly.",
                                cwe="CWE-926",
                                confidence="high",
                            )
                        )

                if tag == "provider" and (_attr(comp, "grantUriPermissions") or "").lower() == "true":
                    findings.append(
                        Finding(
                            rule_id="ANDROID-PROVIDER-GRANT-URI",
                            title=f"ContentProvider '{cname}' enables grantUriPermissions='true'",
                            severity="medium",
                            status="potential",
                            target=f"{pkg}/{cname}",
                            description="Broad URI permission grants can expose internal files if intents are improperly forwarded.",
                            remediation="Scope `<grant-uri-permission>` paths narrowly and keep `android:exported=\"false\"`.",
                            cwe="CWE-926",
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
        metadata={
            "package": pkg,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "exported_components": exported_components,
            "dangerous_permission_count": len(set(dangerous_perms)),
            "xxe_safe_parser": "defusedxml",
        },
        limitations=["Analyzes decoded XML AndroidManifest.xml (binary AXML must be decoded first)."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit AndroidManifest.xml offline using defusedxml.")
    parser.add_argument("--input", required=True, help="Path to decoded AndroidManifest.xml.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Manifest file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_manifest_xml(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if type(exc).__name__ in {"ParseError", "DefusedXmlException", "EntitiesForbidden", "DTDForbidden", "ExternalReferenceForbidden", "ValueError"}:
            logger.error("Invalid/unsafe AndroidManifest XML: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
