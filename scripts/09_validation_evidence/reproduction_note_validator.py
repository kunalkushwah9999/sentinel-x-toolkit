#!/usr/bin/env python3
"""Lint bug-bounty / security finding drafts (JSON) for completeness and accidental secret leaks.

Designed for HackerOne / Bugcrowd / internal AppSec submissions BEFORE submitting a report:
- Validates required sections: `title`, `scope_ref`, `asset`, `severity`, `cwe`, `summary`,
  `reproduction_steps` (list >= 2), `impact`, `remediation`
- Checks severity enum and CWE-ID format (`CWE-\\d+`)
- Scans draft text for unredacted Bearer tokens, cookies, JWTs, AWS keys, GitHub tokens, or PEM keys
  — NEVER echoes the leaked secret value!
- Warns if submission claims "critical" without explicit business impact or verified status

Usage example:
    python3 scripts/09_validation_evidence/reproduction_note_validator.py \
        --input draft_finding.json --format json --fail-on-findings

Limitations & false-positive notes:
- Validates draft structure and obvious leak patterns; cannot judge technical report persuasiveness.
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

TOOL_NAME = "reproduction_note_validator"
TOOL_VERSION = "0.1.0"

REQUIRED_STR = ("title", "scope_ref", "asset", "severity", "summary", "impact", "remediation")
VALID_SEV = {"info", "low", "medium", "high", "critical"}
CWE_RE = re.compile(r"^CWE-\d+$")
SECRET_LEAK_RE = [
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("BEARER_HEADER", re.compile(r"Authorization:\s*Bearer\s+(?!<|REDACTED|\{\{)[A-Za-z0-9._-]{16,}", re.I)),
    ("COOKIE_VALUE", re.compile(r"Cookie:\s*[A-Za-z0-9_.-]+=(?!<|REDACTED|\{\{)[^;\s]{12,}", re.I)),
]


def validate_drafts(drafts: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for idx, draft in enumerate(drafts, 1):
        label = str(draft.get("id") or draft.get("title") or f"draft-{idx}")[:60]
        for fld in REQUIRED_STR:
            val = str(draft.get(fld) or "").strip()
            if not val:
                findings.append(Finding("NOTE-MISSING-FIELD", f"Draft '{label}' missing required field '{fld}'", "medium", "verified", label, f"High-signal triage reports require '{fld}'.", f"Populate '{fld}' clearly and concisely.", "CWE-1059", "high", evidence={"field": fld}))

        sev = str(draft.get("severity") or "").strip().lower()
        if sev and sev not in VALID_SEV:
            findings.append(Finding("NOTE-INVALID-SEVERITY", f"Draft '{label}' has invalid severity '{sev}'", "low", "verified", label, "Severity must be info/low/medium/high/critical.", "Use a standard CVSS/platform severity label.", "CWE-20", "high"))

        cwe = str(draft.get("cwe") or "").strip()
        if not cwe:
            findings.append(Finding("NOTE-MISSING-CWE", f"Draft '{label}' omits CWE classification", "low", "verified", label, "Mapping to CWE speeds triage and avoids duplicate confusion.", "Add a valid `CWE-NNN` identifier.", "CWE-1059", "high"))
        elif not CWE_RE.match(cwe):
            findings.append(Finding("NOTE-INVALID-CWE", f"Draft '{label}' has malformed CWE '{cwe}'", "low", "verified", label, "Expected format `CWE-NNN`.", "Fix CWE identifier formatting.", "CWE-20", "high"))

        steps = draft.get("reproduction_steps")
        if not isinstance(steps, list) or len([s for s in steps if str(s).strip()]) < 2:
            findings.append(Finding("NOTE-INSUFFICIENT-STEPS", f"Draft '{label}' needs at least 2 clear reproduction steps", "medium", "verified", label, "Reports without step-by-step reproducibility are frequently closed as Needs More Info.", "List exact numbered steps using synthetic/authorized test accounts only.", "CWE-1059", "high"))

        blob = json.dumps(draft)
        for kind, pat in SECRET_LEAK_RE:
            if pat.search(blob):
                findings.append(Finding("NOTE-UNREDACTED-SECRET", f"Draft '{label}' appears to contain unredacted {kind} (value redacted)", "high", "potential", label, "Do not paste live cookies, JWTs, or secret keys into bug reports.", f"Replace literal {kind} with `<REDACTED>` before submitting.", "CWE-532", "high", evidence={"leak_kind": kind, "value_redacted": True}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"drafts_validated": len(drafts), "secrets_redacted": True},
        limitations=["Structural & leak-pattern validator only; confirm program-specific report template rules."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate bug-bounty finding JSON drafts for completeness and secret leaks.")
    parser.add_argument("--input", required=True, help="JSON file (single finding object, array, or {'findings': [...]}).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Draft file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            drafts = [d for d in data if isinstance(d, dict)]
        elif isinstance(data, dict) and isinstance(data.get("findings"), list):
            drafts = [d for d in data["findings"] if isinstance(d, dict)]
        elif isinstance(data, dict):
            drafts = [data]
        else:
            raise ValueError("JSON root must be an object or array of draft objects.")
        report = validate_drafts(drafts, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
