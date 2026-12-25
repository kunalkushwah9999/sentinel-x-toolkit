#!/usr/bin/env python3
"""Validate SPDX 2.x JSON SBOM documents for required metadata and supply-chain completeness.

Checks:
- Top-level required SPDX 2.2/2.3 fields: `spdxVersion`, `dataLicense` (`CC0-1.0`), `SPDXID`,
  `name`, `documentNamespace`, `creationInfo` (`created`, `creators`)
- Package required fields: `SPDXID`, `name`, `versionInfo`
- Duplicate `SPDXID` values
- Packages missing `licenseDeclared` / `licenseConcluded` or `externalRefs` PURL
- Packages missing cryptographic `checksums` (SHA-256 preferred)
- Missing `relationships` (`DESCRIBES` root relationship)

Usage example:
    python3 scripts/08_source_deps_secrets/sbom_spdx_validator.py --input sbom.spdx.json --format json

Limitations & false-positive notes:
- Validates SPDX 2.2/2.3 JSON structure offline; does not validate external schema downloads or
  SPDX 3.0 JSON-LD graphs.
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
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "sbom_spdx_validator"
TOOL_VERSION = "0.1.0"
REQ_TOP = ("spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace", "creationInfo")


def validate_spdx(doc: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for fld in REQ_TOP:
        if not doc.get(fld):
            findings.append(Finding("SPDX-MISSING-FIELD", f"Missing required top-level SPDX field '{fld}'", "high", "verified", target, "NTIA/SPDX 2.x compliance requires this document header field.", f"Populate '{fld}' in the SPDX document.", "CWE-1059", "high"))

    ver = str(doc.get("spdxVersion", ""))
    if ver and not ver.startswith("SPDX-2."):
        findings.append(Finding("SPDX-UNSUPPORTED-VERSION", f"Non-2.x SPDX version '{ver}'", "info", "informational", target, "Validator targets SPDX 2.2/2.3 JSON structure.", "Confirm schema validator matches document version.", "CWE-1059", "high"))

    if doc.get("dataLicense") and doc.get("dataLicense") != "CC0-1.0":
        findings.append(Finding("SPDX-DATA-LICENSE", f"Unexpected dataLicense '{doc.get('dataLicense')}' (expected CC0-1.0)", "low", "verified", target, "SPDX specification mandates CC0-1.0 for document metadata.", "Set `dataLicense: 'CC0-1.0'`.", "CWE-1059", "high"))

    ci = doc.get("creationInfo")
    if isinstance(ci, dict):
        if not ci.get("created") or not ci.get("creators"):
            findings.append(Finding("SPDX-INCOMPLETE-CREATIONINFO", "creationInfo missing 'created' or 'creators'", "medium", "verified", target, "Provenance timestamps and creator tool/org IDs are required.", "Populate both `created` (ISO-8601 UTC) and `creators`.", "CWE-1059", "high"))

    pkgs = doc.get("packages") or []
    if not isinstance(pkgs, list):
        raise ValueError("SPDX 'packages' field must be an array.")

    seen_ids: set[str] = set()
    missing_ver = 0
    missing_lic = 0
    missing_chk = 0
    missing_purl = 0
    for idx, pkg in enumerate(pkgs, 1):
        if not isinstance(pkg, dict):
            continue
        pid = str(pkg.get("SPDXID") or "")
        pname = str(pkg.get("name") or f"pkg-{idx}")
        if not pid:
            findings.append(Finding("SPDX-PKG-NO-ID", f"Package '{pname}' missing SPDXID", "medium", "verified", pname, "Every SPDX package requires a unique SPDXID.", "Assign a unique `SPDXRef-...` identifier.", "CWE-1059", "high"))
        elif pid in seen_ids:
            findings.append(Finding("SPDX-DUPLICATE-ID", f"Duplicate SPDXID '{pid}'", "high", "verified", pid, "SPDXIDs must be unique within a document.", "Deduplicate or disambiguate SPDXRef identifiers.", "CWE-1059", "high"))
        else:
            seen_ids.add(pid)
        if not pkg.get("versionInfo"):
            missing_ver += 1
        if not pkg.get("licenseDeclared") and not pkg.get("licenseConcluded"):
            missing_lic += 1
        if not pkg.get("checksums"):
            missing_chk += 1
        refs = pkg.get("externalRefs") or []
        if not any(isinstance(r, dict) and r.get("referenceType") == "purl" for r in refs):
            missing_purl += 1

    if missing_ver:
        findings.append(Finding("SPDX-PKG-MISSING-VERSION", f"{missing_ver}/{len(pkgs)} package(s) missing versionInfo", "medium", "verified", target, "NTIA minimum SBOM elements require component versions.", "Emit exact pinned versions for every package.", "CWE-1104", "high"))
    if missing_lic:
        findings.append(Finding("SPDX-PKG-MISSING-LICENSE", f"{missing_lic}/{len(pkgs)} package(s) missing declared/concluded license", "low", "verified", target, "License metadata supports compliance triage.", "Populate SPDX license identifiers or `NOASSERTION`.", "CWE-1104", "high"))
    if missing_chk:
        findings.append(Finding("SPDX-PKG-MISSING-CHECKSUM", f"{missing_chk}/{len(pkgs)} package(s) missing checksums", "low", "verified", target, "Cryptographic checksums enable artifact integrity verification.", "Include SHA-256 package checksums.", "CWE-354", "high"))
    if missing_purl:
        findings.append(Finding("SPDX-PKG-MISSING-PURL", f"{missing_purl}/{len(pkgs)} package(s) missing Package URL (purl)", "info", "informational", target, "PURL externalRefs improve vulnerability-feed matching (OSV/NVD).", "Add `externalRefs` with `referenceType: 'purl'`.", "CWE-1104", "high"))

    rels = doc.get("relationships") or []
    if not any(isinstance(r, dict) and r.get("relationshipType") == "DESCRIBES" for r in rels):
        findings.append(Finding("SPDX-MISSING-DESCRIBES", "No DESCRIBES root relationship found", "low", "verified", target, "SPDX documents should explicitly declare what root element they describe.", "Add `SPDXRef-DOCUMENT DESCRIBES <root>` relationship.", "CWE-1059", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"package_count": len(pkgs), "relationship_count": len(rels), "spdx_version": ver},
        limitations=["Offline SPDX 2.x structural validator; does not fetch external JSON Schema."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate SPDX 2.x JSON SBOM files offline.")
    parser.add_argument("--input", required=True, help="Path to SPDX JSON SBOM file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("SBOM file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("SPDX JSON root must be an object.")
        report = validate_spdx(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid SPDX JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
