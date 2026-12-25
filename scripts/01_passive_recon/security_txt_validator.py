#!/usr/bin/env python3
"""Validate RFC 9116 `security.txt` files offline or via authorized scoped HTTPS fetch.

Checks required and optional fields, ISO-8601 UTC expiration (expired, near-expiry,
or >1 year per RFC 9116 Section 2.5.5), HTTPS URIs for Contact/Policy/Canonical/
Encryption/CSAF, duplicate single-valued fields, unknown directives, BCP 47 language
tags, and OpenPGP clear-signing hints.

Usage example:
    python3 scripts/01_passive_recon/security_txt_validator.py --input security.txt --format json
    python3 scripts/01_passive_recon/security_txt_validator.py \
        --url https://app.example.test/.well-known/security.txt \
        --scope examples/scope.example.json --confirm-authorized --format json

Limitations & false-positive notes:
- OpenPGP cryptographic signature verification is not executed offline without
  the referenced public key and a PGP library.
- Active `--url` mode enforces central scope validation and `--confirm-authorized`.
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_VIOLATION,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.http_safe import safe_fetch
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "security_txt_validator"
TOOL_VERSION = "0.1.0"

KNOWN_FIELDS = {
    "contact",
    "expires",
    "encryption",
    "acknowledgments",
    "preferred-languages",
    "canonical",
    "policy",
    "hiring",
    "csaf",
}
SINGLE_VALUE_FIELDS = {"expires", "preferred-languages"}
HTTPS_ONLY_FIELDS = {"encryption", "acknowledgments", "canonical", "policy", "hiring", "csaf"}
LANG_TAG_RE = re.compile(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$")


def _parse_iso_datetime(raw: str) -> datetime | None:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _strip_pgp_clearsign(text: str) -> tuple[str, bool]:
    if "-----BEGIN PGP SIGNED MESSAGE-----" not in text:
        return text, False
    lines = text.splitlines()
    body: list[str] = []
    in_body = False
    after_headers = False
    for line in lines:
        if line.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
            in_body = True
            after_headers = False
            continue
        if in_body and not after_headers:
            if line.strip() == "":
                after_headers = True
            continue
        if line.startswith("-----BEGIN PGP SIGNATURE-----"):
            break
        if after_headers:
            body.append(line[2:] if line.startswith("- ") else line)
    return "\n".join(body), True


def validate_security_txt(
    raw_text: str,
    target: str,
    *,
    now_utc: datetime | None = None,
    warn_days: int = 30,
    mode: str = "passive-offline",
) -> ToolReport:
    started = utc_now_iso()
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    text, pgp_signed = _strip_pgp_clearsign(raw_text)
    fields: dict[str, list[str]] = {}
    findings: list[Finding] = []

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            findings.append(
                Finding(
                    rule_id="SECTXT-MALFORMED-LINE",
                    title="Malformed line missing ':' delimiter",
                    severity="low",
                    status="verified",
                    target=f"{target}:{line_no}",
                    description=f"Line could not be parsed as `Field: value`: {line[:80]!r}.",
                    remediation="Ensure every non-comment line matches RFC 9116 `Field: value` syntax.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )
            continue
        key, val = line.split(":", 1)
        norm_key = key.strip().lower()
        norm_val = val.strip()
        if not norm_val:
            findings.append(
                Finding(
                    rule_id="SECTXT-EMPTY-VALUE",
                    title=f"Field '{key.strip()}' has an empty value",
                    severity="low",
                    status="verified",
                    target=f"{target}:{line_no}",
                    description="RFC 9116 directives require non-empty values.",
                    remediation="Populate a valid value or remove the empty directive.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )
            continue
        fields.setdefault(norm_key, []).append(norm_val)
        if norm_key not in KNOWN_FIELDS:
            findings.append(
                Finding(
                    rule_id="SECTXT-UNKNOWN-FIELD",
                    title=f"Unrecognized security.txt field '{key.strip()}'",
                    severity="info",
                    status="potential",
                    target=f"{target}:{line_no}",
                    description="Field is not part of RFC 9116 standard fields (may be an extension).",
                    remediation="Check for typos against RFC 9116 field names.",
                    confidence="medium",
                )
            )

    # Required: Contact
    contacts = fields.get("contact", [])
    if not contacts:
        findings.append(
            Finding(
                rule_id="SECTXT-MISSING-CONTACT",
                title="Required 'Contact' field is missing",
                severity="high",
                status="verified",
                target=target,
                description="RFC 9116 requires at least one `Contact` URI (mailto:, https://, or tel:).",
                remediation="Add `Contact: mailto:security@example.test` or an HTTPS disclosure form.",
                cwe="CWE-1059",
                confidence="high",
            )
        )
    else:
        for c in contacts:
            scheme = urlparse(c).scheme.lower()
            if scheme == "http":
                findings.append(
                    Finding(
                        rule_id="SECTXT-INSECURE-CONTACT-HTTP",
                        title="Contact URI uses plaintext HTTP",
                        severity="medium",
                        status="verified",
                        target=target,
                        description=f"Contact URI `{c}` should use HTTPS, mailto:, or tel:.",
                        remediation="Switch the contact page URL to `https://`.",
                        cwe="CWE-319",
                        confidence="high",
                    )
                )
            elif scheme not in {"mailto", "https", "tel"}:
                findings.append(
                    Finding(
                        rule_id="SECTXT-INVALID-CONTACT-SCHEME",
                        title=f"Unsupported Contact URI scheme '{scheme or 'missing'}'",
                        severity="medium",
                        status="verified",
                        target=target,
                        description=f"Observed `{c}`; expected `mailto:`, `https://`, or `tel:`.",
                        remediation="Use a valid RFC 9116 Contact URI.",
                        cwe="CWE-20",
                        confidence="high",
                    )
                )

    # Required: Expires
    expires_vals = fields.get("expires", [])
    if not expires_vals:
        findings.append(
            Finding(
                rule_id="SECTXT-MISSING-EXPIRES",
                title="Required 'Expires' field is missing",
                severity="medium",
                status="verified",
                target=target,
                description="RFC 9116 requires a single ISO-8601 `Expires` timestamp with timezone.",
                remediation="Add `Expires: <YYYY-MM-DDTHH:MM:SSZ>` set less than 1 year in the future.",
                cwe="CWE-1059",
                confidence="high",
            )
        )
    else:
        if len(expires_vals) > 1:
            findings.append(
                Finding(
                    rule_id="SECTXT-DUPLICATE-EXPIRES",
                    title="Multiple 'Expires' fields declared",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="RFC 9116 prohibits more than one `Expires` field.",
                    remediation="Keep exactly one `Expires` line.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )
        exp_dt = _parse_iso_datetime(expires_vals[0])
        if exp_dt is None:
            findings.append(
                Finding(
                    rule_id="SECTXT-INVALID-EXPIRES",
                    title="Invalid or timezone-less 'Expires' timestamp",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Observed `Expires: {expires_vals[0]}`; ISO-8601 with explicit timezone (`Z` or `+00:00`) is required.",
                    remediation="Format as UTC ISO-8601, e.g., `2027-06-01T00:00:00Z`.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )
        else:
            delta_days = (exp_dt - now).days
            if exp_dt <= now:
                findings.append(
                    Finding(
                        rule_id="SECTXT-EXPIRED",
                        title="security.txt has expired",
                        severity="medium",
                        status="verified",
                        target=target,
                        description=f"Expired at {exp_dt.isoformat()} ({abs(delta_days)} day(s) ago).",
                        remediation="Verify contacts and renew `Expires` for <=1 year ahead.",
                        cwe="CWE-1059",
                        confidence="high",
                    )
                )
            elif delta_days <= warn_days:
                findings.append(
                    Finding(
                        rule_id="SECTXT-EXPIRING-SOON",
                        title=f"security.txt expires within {warn_days} day(s)",
                        severity="low",
                        status="verified",
                        target=target,
                        description=f"Expires on {exp_dt.isoformat()} ({delta_days} day(s) left).",
                        remediation="Schedule review and refresh `Expires`.",
                        confidence="high",
                    )
                )
            elif delta_days > 366:
                findings.append(
                    Finding(
                        rule_id="SECTXT-EXPIRES-TOO-FAR",
                        title="Expires timestamp is more than 1 year in the future",
                        severity="low",
                        status="verified",
                        target=target,
                        description=f"RFC 9116 recommends setting `Expires` less than 1 year ahead ({delta_days} days observed).",
                        remediation="Shorten `Expires` to <=365 days and automate periodic review.",
                        confidence="high",
                    )
                )

    for dup_key in SINGLE_VALUE_FIELDS - {"expires"}:
        if len(fields.get(dup_key, [])) > 1:
            findings.append(
                Finding(
                    rule_id="SECTXT-DUPLICATE-SINGLETON",
                    title=f"Field '{dup_key}' appears more than once",
                    severity="low",
                    status="verified",
                    target=target,
                    description=f"RFC 9116 permits only a single `{dup_key}` line (use comma-separated tags for Preferred-Languages).",
                    remediation="Consolidate into one line.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )

    for field_name in HTTPS_ONLY_FIELDS:
        for val in fields.get(field_name, []):
            parsed = urlparse(val)
            if parsed.scheme.lower() != "https" or not parsed.netloc:
                sev = "medium" if parsed.scheme.lower() == "http" else "low"
                findings.append(
                    Finding(
                        rule_id="SECTXT-NON-HTTPS-URI",
                        title=f"Field '{field_name}' should use an https:// URI",
                        severity=sev,
                        status="verified",
                        target=target,
                        description=f"Observed `{field_name}: {val}`.",
                        remediation="Use an `https://` URI for integrity and confidentiality.",
                        cwe="CWE-319",
                        confidence="high",
                    )
                )

    for lang_line in fields.get("preferred-languages", []):
        for tag in [t.strip() for t in lang_line.split(",") if t.strip()]:
            if not LANG_TAG_RE.match(tag):
                findings.append(
                    Finding(
                        rule_id="SECTXT-INVALID-LANG-TAG",
                        title=f"Invalid Preferred-Languages tag '{tag}'",
                        severity="info",
                        status="verified",
                        target=target,
                        description="Preferred-Languages expects comma-separated BCP 47 language tags (e.g., `en, hi, de`).",
                        remediation="Fix the language tag syntax.",
                        confidence="medium",
                    )
                )

    if pgp_signed and not fields.get("canonical"):
        findings.append(
            Finding(
                rule_id="SECTXT-SIGNED-NO-CANONICAL",
                title="PGP-signed security.txt lacks 'Canonical' field",
                severity="low",
                status="verified",
                target=target,
                description="RFC 9116 recommends including `Canonical` when signing security.txt to prevent replay on other hosts.",
                remediation="Add `Canonical: https://<host>/.well-known/security.txt` before signing.",
                cwe="CWE-347",
                confidence="high",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "fields": fields,
            "pgp_signed_envelope_detected": pgp_signed,
            "rfc9116_compliant_structure": not any(f.severity in {"high", "medium", "critical"} for f in findings),
        },
        limitations=[
            "PGP cryptographic signatures are detected structurally but not cryptographically verified.",
            "Does not fetch external Encryption/Policy/Canonical URIs.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate RFC 9116 security.txt files offline or over scoped HTTPS.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Path to local security.txt file.")
    group.add_argument("--url", help="Authorized in-scope URL to fetch security.txt via read-only GET.")
    parser.add_argument("--warn-days", type=int, default=30, help="Near-expiry warning threshold (days).")
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            report = validate_security_txt(path.read_text(encoding="utf-8"), str(path), warn_days=args.warn_days)
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(
                args.url,
                scope=scope,
                category="passive",
                authorized=args.confirm_authorized,
                method="GET",
                timeout=args.timeout,
            )
            if resp.status != 200:
                report = ToolReport(
                    tool=TOOL_NAME,
                    version=TOOL_VERSION,
                    mode="active-scoped",
                    target=resp.url,
                    started_at=utc_now_iso(),
                    finished_at=utc_now_iso(),
                    findings=[
                        Finding(
                            rule_id="SECTXT-HTTP-NON-200",
                            title=f"security.txt returned HTTP {resp.status}",
                            severity="info",
                            status="verified",
                            target=resp.url,
                            description=f"Expected HTTP 200; observed {resp.status}.",
                            remediation="Publish RFC 9116 security.txt at `/.well-known/security.txt` with HTTP 200.",
                            confidence="high",
                        )
                    ],
                    metadata={"http_status": resp.status},
                )
            else:
                report = validate_security_txt(
                    resp.body.decode("utf-8", errors="replace"),
                    resp.url,
                    warn_days=args.warn_days,
                    mode="active-scoped",
                )
                report.metadata["http_status"] = resp.status
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except (OSError, urllib.error.URLError) as exc:
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
