#!/usr/bin/env python3
"""Static Firebase Firestore & Storage security-rules auditor (CWE-862 / CWE-639).

Inspects `firestore.rules` and `storage.rules` files offline:
- `allow read, write: if true;` (world-readable/writable database!)
- `allow write: if request.auth != null;` missing `request.auth.uid ==` ownership guard
- Temporary time-bombed rules (`request.time < timestamp.date(...)`)
- Storage write rules lacking `contentType` / `size` bounds

Usage example:
    python3 scripts/13_web_api_elite/firebase_firestore_rules_auditor.py --input firestore.rules --format json

Limitations & false-positive notes:
- Public catalog collections may intentionally allow `read: if true`; verify write rules strictly.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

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

TOOL_NAME = "firebase_firestore_rules_auditor"
TOOL_VERSION = "0.1.0"


def scan_rules(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith("//"):
            continue
        loc = f"{rel}:{idx}"
        if re.search(r"allow\s+[^:]*\b(?:write|create|update|delete|read,\s*write)\b[^:]*:\s*if\s+true\s*;", line, re.I):
            findings.append(Finding("FIREBASE-ALLOW-ALL-TRUE", "Firebase rule permits unauthenticated write/read-write (if true)", "critical", "verified", loc, "Open Firestore/Storage rules expose the entire database/bucket publicly.", "Require authentication AND ownership checks (`request.auth.uid == userId`).", "CWE-862", "high"))
        elif re.search(r"allow\s+read\s*:\s*if\s+true\s*;", line, re.I):
            findings.append(Finding("FIREBASE-PUBLIC-READ", "Firebase rule allows unauthenticated public read", "medium", "potential", loc, "Confirm collection intentionally stores strictly public non-PII data.", "Restrict sensitive collections to authenticated owners/members.", "CWE-200", "high"))
        if re.search(r"allow\s+[^:]*\b(?:write|update|delete)\b[^:]*:\s*if\s+request\.auth\s*!=\s*null\s*;", line, re.I):
            findings.append(Finding("FIREBASE-AUTH-NO-OWNER", "Firebase write rule checks login only without uid/ownership check", "high", "verified", loc, "Any authenticated user can modify or delete other users' documents (BOLA/IDOR!).", "Add `&& request.auth.uid == resource.data.ownerId` (or document ID match).", "CWE-639", "high"))
        if re.search(r"request\.time\s*<\s*timestamp\.date\s*\(", line, re.I):
            findings.append(Finding("FIREBASE-TEST-MODE-DATE-RULE", "Firebase uses temporary test-mode date-expiry rule", "high", "verified", loc, "Default test-mode rules leave data open until the cutoff timestamp.", "Replace immediately with explicit auth and ownership rules.", "CWE-862", "high"))
    if "firebase.storage" in content and "allow write" in content and not re.search(r"(?:contentType|request\.resource\.size)", content):
        findings.append(Finding("FIREBASE-STORAGE-NO-TYPE-SIZE", "Firebase Storage rules lack visible contentType/size restrictions", "medium", "potential", rel, "Unbounded uploads allow arbitrary MIME/size abuse.", "Restrict `request.resource.size` and `request.resource.contentType`.", "CWE-434", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else sorted(target_path.rglob("*.rules"))
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_rules(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-firebase-rules", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Offline rules review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Firebase Firestore and Storage .rules security auditor.")
    parser.add_argument("--input", required=True, help="Rules file or directory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
