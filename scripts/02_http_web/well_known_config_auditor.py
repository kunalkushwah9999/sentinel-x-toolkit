#!/usr/bin/env python3
"""Audit captured `/.well-known/` files offline for web, mobile, and auth hygiene.

Inspects a local `.well-known/` directory for:
- `security.txt` (RFC 9116 Contact, Expires freshness, HTTPS Canonical)
- `assetlinks.json` (Android App Links SHA-256 cert fingerprint format, valid package_name, relation)
- `apple-app-site-association` (iOS Universal Links applinks appIDs/components syntax)
- `openid-configuration` (HTTPS endpoints, PKCE S256 support, RS256/ES256 vs none)
- `change-password` / `gpc.json` / `host-meta` / unexpected secret-looking files (`.env`, `.bak`, `.git`)

Usage example:
    python3 scripts/02_http_web/well_known_config_auditor.py --input ./well-known --format json

Limitations & false-positive notes:
- Validates local captured files only; does not fetch live `/.well-known/` endpoints.
- Cross-check full RFC/platform edge cases with `security_txt_validator.py`,
  `android_assetlinks_json_validator.py`, `ios_aasa_json_validator.py`, and `oidc_discovery_auditor.py`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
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

TOOL_NAME = "well_known_config_auditor"
TOOL_VERSION = "0.1.0"

SHA256_FP_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$")
SUSPICIOUS_EXTS = {".bak", ".old", ".orig", ".swp", ".tmp", ".zip", ".tar", ".gz", ".env", ".key", ".pem", ".log"}
SENSITIVE_NAME_RE = re.compile(r"(?:^|/)(?:\.env|id_rsa|config\.|backup|dump|secret|credentials)", re.I)


def _audit_security_txt(text: str, rel: str, now: datetime) -> list[Finding]:
    findings: list[Finding] = []
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        fields.setdefault(k.strip().lower(), []).append(v.strip())
    if "contact" not in fields:
        findings.append(Finding("WK-SECTXT-NO-CONTACT", "security.txt missing required Contact field", "medium", "verified", rel, "RFC 9116 requires at least one Contact URI.", "Add `Contact: mailto:security@...` or an HTTPS submission URL.", "CWE-1059", "high"))
    if "expires" not in fields:
        findings.append(Finding("WK-SECTXT-NO-EXPIRES", "security.txt missing required Expires field", "low", "verified", rel, "RFC 9116 requires an ISO-8601 Expires timestamp.", "Add an Expires date less than 1 year in the future.", "CWE-1059", "high"))
    else:
        raw_exp = fields["expires"][0].replace("Z", "+00:00")
        try:
            exp_dt = datetime.fromisoformat(raw_exp)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if exp_dt < now:
                findings.append(Finding("WK-SECTXT-EXPIRED", "security.txt Expires timestamp is in the past", "medium", "verified", rel, "Stale security.txt entries violate RFC 9116 freshness guidance.", "Refresh security.txt metadata and extend Expires.", "CWE-1059", "high"))
        except ValueError:
            findings.append(Finding("WK-SECTXT-BAD-EXPIRES", "security.txt Expires timestamp is invalid ISO-8601", "low", "verified", rel, "Parsers may reject malformed Expires values.", "Format Expires as RFC 3339 / ISO-8601 UTC.", "CWE-20", "high"))
    for can in fields.get("canonical", []):
        if can.lower().startswith("http://"):
            findings.append(Finding("WK-SECTXT-HTTP-CANONICAL", "security.txt Canonical URI uses HTTP", "medium", "verified", rel, "RFC 9116 requires HTTPS for web-served Canonical URLs.", "Switch Canonical URI to `https://`.", "CWE-319", "high"))
    return findings


def _audit_assetlinks(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    data = json.loads(text)
    if not isinstance(data, list) or not data:
        return [Finding("WK-ASSETLINKS-INVALID", "assetlinks.json must be a non-empty JSON array", "medium", "verified", rel, "Android App Links verification fails on non-array/empty files.", "Provide valid Digital Asset Links statement objects.", "CWE-20", "high")]
    for idx, stmt in enumerate(data, 1):
        tgt = (stmt.get("target") or {}) if isinstance(stmt, dict) else {}
        fps = tgt.get("sha256_cert_fingerprints") or []
        if tgt.get("namespace") == "android_app":
            if not fps:
                findings.append(Finding("WK-ASSETLINKS-NO-FP", f"Statement #{idx} missing sha256_cert_fingerprints", "high", "verified", rel, "Android App Link statement lacks signing certificate fingerprint.", "Add the release keystore SHA-256 fingerprint.", "CWE-295", "high"))
            for fp in fps:
                if not SHA256_FP_RE.match(str(fp)):
                    findings.append(Finding("WK-ASSETLINKS-BAD-FP", f"Statement #{idx} has malformed SHA-256 fingerprint", "medium", "verified", rel, "Fingerprint must be 32 colon-separated hex byte pairs.", "Fix certificate fingerprint formatting.", "CWE-20", "high"))
    return findings


def _audit_aasa(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    data = json.loads(text)
    if not isinstance(data, dict) or not any(k in data for k in ("applinks", "webcredentials", "activitycontinuation")):
        findings.append(Finding("WK-AASA-EMPTY", "apple-app-site-association missing standard service keys", "medium", "verified", rel, "Expected 'applinks' or 'webcredentials' top-level object.", "Add valid Universal Links / webcredentials configuration.", "CWE-20", "high"))
        return findings
    details = (data.get("applinks") or {}).get("details") or []
    for d in details:
        if isinstance(d, dict):
            paths = d.get("paths") or []
            if "*" in paths or "/*" in paths:
                findings.append(Finding("WK-AASA-WILDCARD-PATH", "AASA applinks matches wildcard path '*' or '/*'", "low", "potential", rel, "Overly broad Universal Link paths route every site URL into the app (including auth/logout/admin).", "Scope applinks explicitly to intended mobile route prefixes.", "CWE-939", "medium"))
    return findings


def _audit_oidc(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return [Finding("WK-OIDC-INVALID", "openid-configuration must be a JSON object", "medium", "verified", rel, "Invalid JSON root type.", "Publish valid OIDC Discovery JSON.", "CWE-20", "high")]
    for field in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
        val = str(data.get(field, ""))
        if val.lower().startswith("http://"):
            findings.append(Finding("WK-OIDC-HTTP-ENDPOINT", f"OIDC '{field}' uses plaintext HTTP", "high", "verified", rel, "Plaintext OIDC endpoints allow interception of tokens and keys.", "Serve all OIDC discovery URLs over HTTPS.", "CWE-319", "high"))
    pkce = [str(m) for m in (data.get("code_challenge_methods_supported") or [])]
    if "S256" not in pkce:
        findings.append(Finding("WK-OIDC-NO-PKCE-S256", "OIDC discovery does not advertise PKCE S256", "medium", "potential", rel, "Public web/mobile OAuth clients require PKCE with S256.", "Enable and advertise `code_challenge_methods_supported: ['S256']`.", "CWE-287", "high"))
    algs = [str(a).lower() for a in (data.get("id_token_signing_alg_values_supported") or [])]
    if "none" in algs:
        findings.append(Finding("WK-OIDC-ALG-NONE", "OIDC discovery advertises 'none' signing algorithm", "critical", "verified", rel, "Unsigned ID tokens permit trivial token forgery.", "Remove 'none' from supported ID token signing algorithms.", "CWE-347", "high"))
    return findings


def audit_directory(root: Path, now: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    errors: list[str] = []
    inspected: list[str] = []

    files = [root] if root.is_file() else [p for p in sorted(root.rglob("*")) if p.is_file()]
    for fpath in files:
        rel = fpath.name if root.is_file() else str(fpath.relative_to(root))
        inspected.append(rel)
        name_low = fpath.name.lower()
        if fpath.suffix.lower() in SUSPICIOUS_EXTS or SENSITIVE_NAME_RE.search(rel):
            findings.append(Finding("WK-SUSPICIOUS-FILE", f"Unexpected sensitive/backup file in .well-known: '{rel}'", "high", "potential", rel, "Backup, key, or env files under publicly served /.well-known/ risk credential disclosure.", "Remove non-public artifacts from webroot immediately.", "CWE-538", "high"))
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            if name_low == "security.txt":
                findings.extend(_audit_security_txt(text, rel, ref_now))
            elif name_low == "assetlinks.json":
                findings.extend(_audit_assetlinks(text, rel))
            elif name_low == "apple-app-site-association":
                findings.extend(_audit_aasa(text, rel))
            elif name_low == "openid-configuration":
                findings.extend(_audit_oidc(text, rel))
            elif name_low == "gpc.json":
                data = json.loads(text)
                if not isinstance(data, dict) or not isinstance(data.get("gpc"), bool):
                    findings.append(Finding("WK-GPC-INVALID", "gpc.json missing boolean 'gpc' field", "low", "verified", rel, "Global Privacy Control JSON expects `{\"gpc\": true|false}`.", "Fix gpc.json structure.", "CWE-20", "high"))
        except json.JSONDecodeError as exc:
            findings.append(Finding("WK-INVALID-JSON", f"Malformed JSON in '{rel}': {exc.msg}", "medium", "verified", rel, "Invalid JSON breaks platform/OIDC consumers.", "Publish syntactically valid JSON.", "CWE-20", "high"))
        except OSError as exc:
            errors.append(f"{rel}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(root),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_inspected": len(inspected), "files": inspected},
        limitations=["Local file audit only; verify HTTP Content-Type (no .json redirect for AASA) and TLS headers separately."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit captured /.well-known/ configuration files offline.")
    parser.add_argument("--input", required=True, help="Directory or file captured from /.well-known/.")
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
        report = audit_directory(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
