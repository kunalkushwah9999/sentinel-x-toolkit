#!/usr/bin/env python3
"""Static SAML/SSO assertion-consumer configuration & code auditor (CWE-347 / CWE-287).

Checks Python (`python3-saml`), Node (`passport-saml`, `@node-saml`), Java, and PHP SAML code/JSON:
- `strict: false` or disabled `wantAssertionsSigned` / `wantMessagesSigned` / `wantAudienceRestriction`
- Missing `InResponseTo` check or disabled signature validation (`signatureAlgorithm: sha1`)
- Weak SHA-1 digest/signature algorithms in SAML SSO configuration

Usage example:
    python3 scripts/13_web_api_elite/saml_assertion_code_auditor.py --input ./sso --format json

Limitations & false-positive notes:
- Static source/config check only; IdP metadata enforcement is verified separately.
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

TOOL_NAME = "saml_assertion_code_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".java", ".php", ".rb"}
SAML_CTX_RE = re.compile(r"(saml|OneLogin_Saml|passport-saml|node-saml|wantAssertionsSigned|SAMLResponse)", re.I)

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("SAML-STRICT-DISABLED", "critical", "CWE-347", re.compile(r"""['"]?strict['"]?\s*[:=]\s*(?:false|False)\b"""), "SAML SP strict validation mode disabled", "Enable `strict: true` so signature, audience, destination, and time conditions are enforced."),
    ("SAML-ASSERTION-UNSIGNED", "critical", "CWE-347", re.compile(r"""['"]?(?:wantAssertionsSigned|want_assertions_signed)['"]?\s*[:=]\s*(?:false|False)\b""", re.I), "SAML WantAssertionsSigned disabled", "Require signed SAML assertions (`wantAssertionsSigned: true`) and/or signed responses."),
    ("SAML-RESPONSE-UNSIGNED", "high", "CWE-347", re.compile(r"""['"]?(?:wantMessagesSigned|want_messages_signed|wantAuthnResponseSigned)['"]?\s*[:=]\s*(?:false|False)\b""", re.I), "SAML response/message signature requirement disabled", "Require signed SAML Response messages from the IdP."),
    ("SAML-INRESPONSETO-DISABLED", "high", "CWE-294", re.compile(r"""['"]?(?:validateInResponseTo|validate_in_response_to|rejectUnsolicitedResponsesWithInResponseTo)['"]?\s*[:=]\s*(?:false|False|['"]never['"])(?![A-Za-z0-9_])""", re.I), "SAML InResponseTo validation disabled (login CSRF / replay risk)", "Validate `InResponseTo` against the SP-initiated request ID stored in the session."),
    ("SAML-AUDIENCE-CHECK-OFF", "high", "CWE-287", re.compile(r"""['"]?(?:audience|wantAudienceValidation|checkAudience)['"]?\s*[:=]\s*(?:false|False)\b""", re.I), "SAML audience restriction validation disabled", "Enforce strict SP entityID audience validation to prevent cross-SP assertion replay."),
    ("SAML-WEAK-SHA1", "medium", "CWE-327", re.compile(r"""(?:rsa-sha1|xmldsig#sha1|signatureAlgorithm['"]?\s*[:=]\s*['"]sha1['"])""", re.I), "SAML configured to use deprecated SHA-1 signature/digest", "Upgrade SAML signature and digest algorithms to SHA-256 (`rsa-sha256` / `xmlenc#sha256`)."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    if not SAML_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"SAML SSO security flaw '{rule_id}' detected.", rem, cwe, "high" if rule_id != "SAML-WEAK-SHA1" else "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Static source/config scan; runtime XML signature-wrapping tests require authorized lab setups."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static SAML/SSO assertion-consumer config and code auditor.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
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
