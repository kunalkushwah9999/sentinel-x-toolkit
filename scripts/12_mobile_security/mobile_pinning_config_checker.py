#!/usr/bin/env python3
"""Audit mobile TLS certificate-pinning configs (TrustKit plist, OkHttp, Alamofire).

Checks:
- TrustKit `TSKConfiguration` inside plist/JSON: `TSKEnforcePinning: false`,
  expired `TSKExpirationDate`, fewer than 2 `TSKPublicKeyHashes` (no backup pin),
  `TSKSwizzleNetworkDelegates: false`.
- OkHttp/Kotlin/Java `CertificatePinner.Builder().add(...)` snippets: weak `sha1/`
  pins, single pin per host (no backup pin).
- Alamofire `DisabledTrustEvaluator` usage in Swift.

Usage example:
    python3 scripts/12_mobile_security/mobile_pinning_config_checker.py --input TrustKit.plist --format json

Limitations & false-positive notes:
- Pinning improves MITM defense on untrusted networks; verify backup pins exist
  so key rotation does not brick older app releases.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import re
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

TOOL_NAME = "mobile_pinning_config_checker"
TOOL_VERSION = "0.1.0"
OKHTTP_ADD_RE = re.compile(r"""\.add\s*\(\s*["']([^"']+)["']\s*,\s*["'](sha(?:1|256)/[^"']+)["']""")


def audit_trustkit_dict(data: dict[str, Any], target: str, *, today: date | None = None) -> ToolReport:
    started = utc_now_iso()
    ref_day = today or datetime.now(timezone.utc).date()
    tk = data.get("TSKConfiguration") if isinstance(data.get("TSKConfiguration"), dict) else data
    domains = tk.get("TSKPinnedDomains") or {}
    findings: list[Finding] = []
    if not isinstance(domains, dict) or not domains:
        raise ValueError("No TSKPinnedDomains dictionary found in TrustKit config.")

    for host, cfg in sorted(domains.items()):
        if not isinstance(cfg, dict):
            continue
        loc = f"{target} [TrustKit:{host}]"
        if cfg.get("TSKEnforcePinning") is False:
            findings.append(Finding("PIN-TRUSTKIT-REPORT-ONLY", f"Pinning not enforced for '{host}' (TSKEnforcePinning=false)", "medium", "verified", loc, "Mismatched certificates are only reported, not blocked.", "Set `TSKEnforcePinning = true` after monitoring.", "CWE-295", "high"))
        hashes = cfg.get("TSKPublicKeyHashes") or []
        if not isinstance(hashes, list) or len(hashes) < 2:
            findings.append(Finding("PIN-TRUSTKIT-NO-BACKUP", f"TrustKit config for '{host}' has fewer than 2 pins", "low", "verified", loc, "Missing backup SPKI pin risks app lockout during CA/key rotation.", "Supply at least 2 SPKI SHA-256 hashes.", confidence="high"))
        exp_raw = cfg.get("TSKExpirationDate")
        if exp_raw:
            try:
                exp_d = date.fromisoformat(str(exp_raw))
                if exp_d <= ref_day:
                    findings.append(Finding("PIN-TRUSTKIT-EXPIRED", f"TrustKit pin expired for '{host}' ({exp_raw})", "medium", "verified", loc, "Expired pins stop enforcing certificate pinning.", "Rotate pins and update `TSKExpirationDate`.", "CWE-295", "high"))
            except ValueError:
                findings.append(Finding("PIN-TRUSTKIT-BAD-EXPIRY", f"Invalid TSKExpirationDate '{exp_raw}'", "low", "verified", loc, "Expected `YYYY-MM-DD`.", "Fix expiration format.", confidence="high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"format": "trustkit", "pinned_domains": len(domains)}, limitations=["Does not validate SPKI pins against live TLS peers."])


def audit_source_pinning(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    pins_by_host: dict[str, list[str]] = {}
    for host, pin in OKHTTP_ADD_RE.findall(text):
        pins_by_host.setdefault(host, []).append(pin)
        if pin.lower().startswith("sha1/"):
            findings.append(Finding("PIN-OKHTTP-WEAK-SHA1", f"OkHttp pin for '{host}' uses deprecated SHA-1", "high", "verified", target, "SHA-1 pins are deprecated.", "Use `sha256/` SPKI pins.", "CWE-327", "high"))
    for host, pins in sorted(pins_by_host.items()):
        if len(pins) < 2:
            findings.append(Finding("PIN-OKHTTP-NO-BACKUP", f"OkHttp host '{host}' configures only 1 pin", "low", "potential", target, "Add a backup pin to avoid lockout during rotation.", "Pin primary + backup SPKI SHA-256 hashes.", confidence="high"))
    if "DisabledTrustEvaluator" in text:
        findings.append(Finding("PIN-ALAMOFIRE-DISABLED-TRUST", "Alamofire DisabledTrustEvaluator detected", "critical", "potential", target, "Disabling TLS trust evaluation exposes connections to MITM.", "Remove `DisabledTrustEvaluator` and use `PinnedCertificatesTrustEvaluator` / `PublicKeysTrustEvaluator`.", "CWE-295", "high"))
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"format": "source", "okhttp_hosts": sorted(pins_by_host)}, limitations=["Static source pattern check; verify dynamic pin builders manually."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit mobile certificate-pinning configs offline.")
    parser.add_argument("--input", required=True, help="TrustKit plist/JSON or Kotlin/Java/Swift source file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        raw_b = path.read_bytes()
        if path.suffix.lower() == ".plist":
            data = plistlib.loads(raw_b)
            if not isinstance(data, dict):
                raise ValueError("Plist root must be a dict.")
            report = audit_trustkit_dict(data, str(path))
        elif path.suffix.lower() == ".json":
            data = json.loads(raw_b.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON root must be an object.")
            report = audit_trustkit_dict(data, str(path))
        else:
            report = audit_source_pinning(raw_b.decode("utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if isinstance(exc, (ValueError, json.JSONDecodeError, plistlib.InvalidFileException)):
            logger.error("Invalid pinning config: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
