#!/usr/bin/env python3
"""Audit Android `network_security_config.xml` offline (`defusedxml`).

Checks MASVS-NETWORK rules:
- `cleartextTrafficPermitted="true"` in `<base-config>` or `<domain-config>`.
- `<certificates src="user"/>` trusted outside `<debug-overrides>` (allows proxy/MITM
  user CA certs in production builds!).
- `<pin-set>` lacking a backup pin (<2 `<pin>` entries), expired expiration date,
  or weak digest algorithm (non-`SHA-256`).
- `<trust-anchors overridePins="true">` outside `<debug-overrides>`.

Usage example:
    python3 scripts/12_mobile_security/android_network_sec_config_auditor.py \
        --input network_security_config.xml --format json

Limitations & false-positive notes:
- Strictly requires `defusedxml`.
- `<certificates src="user"/>` inside `<debug-overrides>` is safe (only active when
  `android:debuggable="true"`).
"""

from __future__ import annotations

import argparse
import sys
from datetime import date, datetime, timezone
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

TOOL_NAME = "android_network_sec_config_auditor"
TOOL_VERSION = "0.1.0"


def _audit_config_block(elem: Any, section: str, target: str, today: date, findings: list[Finding]) -> None:
    is_debug = section == "debug-overrides"
    if elem.attrib.get("cleartextTrafficPermitted", "").lower() == "true":
        domains = [d.text.strip() for d in elem.findall("domain") if d.text]
        label = f"{section} ({', '.join(domains)})" if domains else section
        findings.append(
            Finding(
                rule_id="ANDROID-NSC-CLEARTEXT",
                title=f"Cleartext HTTP traffic permitted in {label}",
                severity="medium" if domains else "high",
                status="verified",
                target=target,
                description="Allowing cleartext HTTP exposes mobile API traffic to passive sniffing and tampering.",
                remediation="Set `cleartextTrafficPermitted=\"false\"` and serve all endpoints over TLS 1.2+.",
                cwe="CWE-319",
                confidence="high",
            )
        )

    ta = elem.find("trust-anchors")
    if ta is not None:
        for cert in ta.findall("certificates"):
            src = cert.attrib.get("src", "").lower()
            override = cert.attrib.get("overridePins", "").lower() == "true"
            if src == "user" and not is_debug:
                findings.append(
                    Finding(
                        rule_id="ANDROID-NSC-USER-CA-PROD",
                        title=f"User-installed CA certificates trusted in '{section}'",
                        severity="high",
                        status="verified",
                        target=target,
                        description="Trusting user CAs in release builds lets rogue/proxy certificates intercept app TLS traffic.",
                        remediation="Move `<certificates src=\"user\"/>` strictly inside `<debug-overrides>`.",
                        cwe="CWE-295",
                        confidence="high",
                    )
                )
            if override and not is_debug:
                findings.append(
                    Finding(
                        rule_id="ANDROID-NSC-OVERRIDE-PINS",
                        title=f"overridePins='true' enabled outside debug-overrides ({section})",
                        severity="high",
                        status="verified",
                        target=target,
                        description="Certificate pinning can be bypassed by user/debug trust anchors in production.",
                        remediation="Remove `overridePins=\"true\"` outside `<debug-overrides>`.",
                        cwe="CWE-295",
                        confidence="high",
                    )
                )

    pin_set = elem.find("pin-set")
    if pin_set is not None:
        pins = pin_set.findall("pin")
        if len(pins) < 2:
            findings.append(
                Finding(
                    rule_id="ANDROID-NSC-NO-BACKUP-PIN",
                    title="pin-set contains fewer than 2 pins (no backup pin)",
                    severity="low",
                    status="verified",
                    target=target,
                    description="Without a backup pin, routine CA/key rotation can lock out installed apps.",
                    remediation="Include at least one primary pin and one offline backup pin.",
                    confidence="high",
                )
            )
        for pin in pins:
            digest = pin.attrib.get("digest", "").upper()
            if digest and digest != "SHA-256":
                findings.append(
                    Finding(
                        rule_id="ANDROID-NSC-WEAK-PIN-DIGEST",
                        title=f"Unexpected pin digest algorithm '{digest}'",
                        severity="medium",
                        status="verified",
                        target=target,
                        description="Android Network Security Config expects `SHA-256` pins.",
                        remediation="Regenerate pins using `digest=\"SHA-256\"`.",
                        cwe="CWE-327",
                        confidence="high",
                    )
                )
        exp_raw = pin_set.attrib.get("expiration", "")
        if exp_raw:
            try:
                exp_d = date.fromisoformat(exp_raw)
                if exp_d <= today:
                    findings.append(
                        Finding(
                            rule_id="ANDROID-NSC-EXPIRED-PINSET",
                            title=f"pin-set expired on {exp_raw}",
                            severity="medium",
                            status="verified",
                            target=target,
                            description="Android disables pinning enforcement after the `expiration` date passes.",
                            remediation="Rotate pins and extend `expiration` in a new app release.",
                            cwe="CWE-295",
                            confidence="high",
                        )
                    )
            except ValueError:
                findings.append(
                    Finding(
                        rule_id="ANDROID-NSC-BAD-PIN-EXPIRY",
                        title=f"Invalid pin-set expiration date '{exp_raw}'",
                        severity="low",
                        status="verified",
                        target=target,
                        description="Expected `YYYY-MM-DD` format.",
                        remediation="Fix the `expiration` attribute.",
                        confidence="high",
                    )
                )


def audit_nsc(xml_text: str, target: str, *, today: date | None = None) -> ToolReport:
    started = utc_now_iso()
    ref_day = today or datetime.now(timezone.utc).date()
    try:
        from defusedxml import ElementTree as DefusedET
    except ImportError as exc:
        raise ValueError("Package 'defusedxml' is required for safe XML parsing.") from exc

    root = DefusedET.fromstring(xml_text)
    if root.tag != "network-security-config":
        raise ValueError(f"Expected <network-security-config> root, got <{root.tag}>.")

    findings: list[Finding] = []
    base = root.find("base-config")
    if base is not None:
        _audit_config_block(base, "base-config", target, ref_day, findings)
    domain_cfgs = root.findall("domain-config")
    for dc in domain_cfgs:
        _audit_config_block(dc, "domain-config", target, ref_day, findings)
    dbg = root.find("debug-overrides")
    if dbg is not None:
        _audit_config_block(dbg, "debug-overrides", target, ref_day, findings)

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "has_base_config": base is not None,
            "domain_config_count": len(domain_cfgs),
            "has_debug_overrides": dbg is not None,
            "xxe_safe_parser": "defusedxml",
        },
        limitations=["Offline XML audit only; does not verify live server SPKI pins."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Android network_security_config.xml offline.")
    parser.add_argument("--input", required=True, help="Path to network_security_config.xml.")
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
        report = audit_nsc(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if type(exc).__name__ in {"ParseError", "DefusedXmlException", "EntitiesForbidden", "DTDForbidden", "ExternalReferenceForbidden", "ValueError"}:
            logger.error("Invalid/unsafe XML: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
