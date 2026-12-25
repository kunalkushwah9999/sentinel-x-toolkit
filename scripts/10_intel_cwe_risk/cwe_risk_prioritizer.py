#!/usr/bin/env python3
"""Enrich normalized findings with CWE context and rank remediation priority offline.

Usage example:
    python3 scripts/10_intel_cwe_risk/cwe_risk_prioritizer.py \
        --input deduped.json --kev known_exploited_vulnerabilities.json --format json

Limitations & false-positive notes:
- Priority scores are heuristic triage aids (not official CVSS scores) and should
  be calibrated to actual asset criticality and compensating controls.
- CWE descriptions are curated offline summaries; consult MITRE CWE for canonical
  full definitions.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    add_common_args,
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "cwe_risk_prioritizer"
TOOL_VERSION = "0.1.0"

CWE_KB: dict[str, dict[str, str]] = {
    "CWE-16": {"name": "Configuration", "owasp": "A05:2021 Security Misconfiguration", "pillar": "Hardening"},
    "CWE-20": {"name": "Improper Input Validation", "owasp": "A03:2021 Injection", "pillar": "Validation"},
    "CWE-79": {"name": "Cross-site Scripting (XSS)", "owasp": "A03:2021 Injection", "pillar": "Output Encoding / CSP"},
    "CWE-95": {"name": "Eval Injection", "owasp": "A03:2021 Injection", "pillar": "Eliminate Dynamic Eval"},
    "CWE-200": {"name": "Exposure of Sensitive Information", "owasp": "A01:2021 Broken Access Control", "pillar": "Data Minimization"},
    "CWE-250": {"name": "Execution with Unnecessary Privileges", "owasp": "A05:2021 Security Misconfiguration", "pillar": "Least Privilege"},
    "CWE-287": {"name": "Improper Authentication", "owasp": "A07:2021 Identification and Authentication Failures", "pillar": "Authentication"},
    "CWE-295": {"name": "Improper Certificate Validation", "owasp": "A02:2021 Cryptographic Failures", "pillar": "PKI / TLS"},
    "CWE-297": {"name": "Improper Validation of Certificate with Host Mismatch", "owasp": "A02:2021 Cryptographic Failures", "pillar": "PKI / TLS"},
    "CWE-298": {"name": "Improper Validation of Certificate Expiration", "owasp": "A02:2021 Cryptographic Failures", "pillar": "PKI Lifecycle"},
    "CWE-306": {"name": "Missing Authentication for Critical Function", "owasp": "API2:2023 Broken Authentication", "pillar": "Authentication"},
    "CWE-312": {"name": "Cleartext Storage of Sensitive Information", "owasp": "A02:2021 Cryptographic Failures", "pillar": "Data Protection"},
    "CWE-319": {"name": "Cleartext Transmission of Sensitive Information", "owasp": "A02:2021 Cryptographic Failures", "pillar": "Transport Encryption"},
    "CWE-326": {"name": "Inadequate Encryption Strength", "owasp": "A02:2021 Cryptographic Failures", "pillar": "Cryptography"},
    "CWE-327": {"name": "Broken or Risky Crypto Algorithm", "owasp": "A02:2021 Cryptographic Failures", "pillar": "Cryptography"},
    "CWE-330": {"name": "Use of Insufficiently Random Values", "owasp": "A02:2021 Cryptographic Failures", "pillar": "CSPRNG"},
    "CWE-346": {"name": "Origin Validation Error", "owasp": "A01:2021 Broken Access Control", "pillar": "Origin Isolation"},
    "CWE-347": {"name": "Improper Verification of Cryptographic Signature", "owasp": "A08:2021 Software and Data Integrity Failures", "pillar": "Signature Verification"},
    "CWE-352": {"name": "Cross-Site Request Forgery (CSRF)", "owasp": "A01:2021 Broken Access Control", "pillar": "SameSite / CSRF Tokens"},
    "CWE-353": {"name": "Missing Support for Integrity Check", "owasp": "A08:2021 Software and Data Integrity Failures", "pillar": "Supply Chain Integrity"},
    "CWE-444": {"name": "HTTP Request/Response Smuggling", "owasp": "A05:2021 Security Misconfiguration", "pillar": "HTTP Consistency"},
    "CWE-494": {"name": "Download of Code Without Integrity Check", "owasp": "A08:2021 Software and Data Integrity Failures", "pillar": "Supply Chain Integrity"},
    "CWE-565": {"name": "Reliance on Cookies without Validation/Integrity", "owasp": "A07:2021 Identification and Authentication Failures", "pillar": "Session Hardening"},
    "CWE-598": {"name": "Use of GET Request with Sensitive Query Strings", "owasp": "A04:2021 Insecure Design", "pillar": "Secret Transport"},
    "CWE-613": {"name": "Insufficient Session Expiration", "owasp": "A07:2021 Identification and Authentication Failures", "pillar": "Session Lifecycle"},
    "CWE-614": {"name": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute", "owasp": "A05:2021 Security Misconfiguration", "pillar": "Session Hardening"},
    "CWE-693": {"name": "Protection Mechanism Failure", "owasp": "A05:2021 Security Misconfiguration", "pillar": "Defense-in-Depth"},
    "CWE-732": {"name": "Incorrect Permission Assignment for Critical Resource", "owasp": "A01:2021 Broken Access Control", "pillar": "Least Privilege"},
    "CWE-770": {"name": "Allocation of Resources Without Limits", "owasp": "API4:2023 Unrestricted Resource Consumption", "pillar": "Rate Limiting"},
    "CWE-798": {"name": "Use of Hard-coded Credentials", "owasp": "A07:2021 Identification and Authentication Failures", "pillar": "Secrets Management"},
    "CWE-829": {"name": "Inclusion of Functionality from Untrusted Control Sphere", "owasp": "A08:2021 Software and Data Integrity Failures", "pillar": "Supply Chain Integrity"},
    "CWE-862": {"name": "Missing Authorization", "owasp": "A01:2021 Broken Access Control", "pillar": "Authorization"},
    "CWE-915": {"name": "Improperly Controlled Modification of Dynamically-Determined Object Attributes", "owasp": "API3:2023 Broken Object Property Level Authorization", "pillar": "Input Allowlisting"},
    "CWE-942": {"name": "Permissive Cross-domain Policy with Untrusted Domains", "owasp": "A05:2021 Security Misconfiguration", "pillar": "CORS Policy"},
    "CWE-1004": {"name": "Sensitive Cookie Without 'HttpOnly' Flag", "owasp": "A05:2021 Security Misconfiguration", "pillar": "Session Hardening"},
    "CWE-1021": {"name": "Improper Restriction of Rendered UI Layers", "owasp": "A05:2021 Security Misconfiguration", "pillar": "Clickjacking Defense"},
    "CWE-1059": {"name": "Insufficient Technical Documentation", "owasp": "API9:2023 Improper Inventory Management", "pillar": "API Inventory"},
    "CWE-1104": {"name": "Use of Unmaintained Third Party Components", "owasp": "A06:2021 Vulnerable and Outdated Components", "pillar": "Dependency Hygiene"},
}

SEV_BASE = {"info": 5, "low": 20, "medium": 45, "high": 70, "critical": 90}
CONF_MULT = {"low": 0.75, "medium": 0.9, "high": 1.0}
STATUS_BONUS = {"verified": 8, "potential": 0, "informational": -5}
EXPOSURE_BONUS = {"internet": 12, "internal": 0, "lab": -10}


def load_kev_cves(path: Path | None) -> set[str]:
    if path is None:
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    vulns = data.get("vulnerabilities") or []
    return {str(v.get("cveID", "")).upper() for v in vulns if isinstance(v, dict) and v.get("cveID")}


def prioritize_findings(
    findings: list[dict[str, Any]],
    *,
    exposure: str = "internal",
    kev_cves: set[str] | None = None,
) -> list[dict[str, Any]]:
    kev = kev_cves or set()
    ranked: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        sev = str(item.get("severity", "info")).lower()
        conf = str(item.get("confidence", "medium")).lower()
        status = str(item.get("status", "potential")).lower()
        cwe = str(item.get("cwe") or "").upper()
        cve = str(item.get("cve") or "").upper()

        base = SEV_BASE.get(sev, 10)
        score = base * CONF_MULT.get(conf, 0.9) + STATUS_BONUS.get(status, 0) + EXPOSURE_BONUS.get(exposure, 0)
        in_kev = bool(cve and cve in kev)
        if in_kev:
            score += 20
        priority_score = max(0, min(100, round(score)))

        if priority_score >= 85:
            tier = "P0-immediate"
        elif priority_score >= 65:
            tier = "P1-urgent"
        elif priority_score >= 40:
            tier = "P2-planned"
        elif priority_score >= 20:
            tier = "P3-backlog"
        else:
            tier = "P4-informational"

        cwe_meta = CWE_KB.get(cwe) if cwe else None
        enriched = dict(item)
        enriched["priority_score"] = priority_score
        enriched["priority_tier"] = tier
        enriched["cisa_kev_match"] = in_kev
        if cwe_meta:
            enriched["cwe_enrichment"] = {
                "cwe": cwe,
                **cwe_meta,
                "reference_url": f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html" if "-" in cwe else "",
            }
        ranked.append(enriched)

    ranked.sort(key=lambda x: (-x["priority_score"], x.get("rule_id", ""), x.get("target", "")))
    return ranked


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Enrich findings with CWE context and rank remediation priority.")
    parser.add_argument("--input", required=True, help="JSON report file containing a 'findings' array.")
    parser.add_argument("--kev", help="Optional offline CISA KEV JSON catalog path.")
    parser.add_argument(
        "--exposure",
        choices=("internet", "internal", "lab"),
        default="internal",
        help="Asset exposure context (default: internal).",
    )
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    started = utc_now_iso()

    in_path = Path(args.input)
    if not in_path.is_file():
        logger.error("Input file not found: %s", in_path)
        return EXIT_INPUT_ERROR

    kev_path: Path | None = None
    if args.kev:
        kev_path = Path(args.kev)
        if not kev_path.is_file():
            logger.error("KEV catalog file not found: %s", kev_path)
            return EXIT_INPUT_ERROR

    try:
        data = json.loads(in_path.read_text(encoding="utf-8"))
        findings = data.get("findings") if isinstance(data, dict) else data
        if not isinstance(findings, list):
            raise ValueError("Input JSON must contain a 'findings' list or be a list of finding objects.")
        kev_cves = load_kev_cves(kev_path)
        ranked = prioritize_findings(findings, exposure=args.exposure, kev_cves=kev_cves)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR

    tiers: dict[str, int] = {}
    for item in ranked:
        t = item["priority_tier"]
        tiers[t] = tiers.get(t, 0) + 1

    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mode": "passive-offline",
        "target": str(in_path),
        "exposure": args.exposure,
        "kev_catalog_loaded": len(kev_cves),
        "started_at": started,
        "finished_at": utc_now_iso(),
        "tier_summary": tiers,
        "findings": ranked,
        "limitations": [
            "Heuristic priority score is a triage aid, not an official CVSS vector or score.",
            "CWE enrichment covers a curated offline subset; consult MITRE CWE for full definitions.",
        ],
    }

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Exposure: {args.exposure} | KEV entries loaded: {len(kev_cves)}",
            f"Tiers: {tiers}",
        ]
        for idx, item in enumerate(ranked, 1):
            cwe = item.get("cwe") or "-"
            lines.append(
                f"  {idx}. [{item['priority_tier']} | {item['priority_score']}/100] {item.get('rule_id')} ({cwe}) -> {item.get('target')}"
            )
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)

    if args.fail_on_findings and any(item["priority_tier"] in {"P0-immediate", "P1-urgent"} for item in ranked):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
