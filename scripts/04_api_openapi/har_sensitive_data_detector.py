#!/usr/bin/env python3
"""Detect sensitive data/PII/credential exposure patterns in HAR archives (strictly redacted!).

Privacy & safety guarantee:
- NEVER outputs raw matched values, tokens, emails, SSNs, card numbers, cookies, or bodies.
- Emits only rule ID, endpoint path (query values stripped), field location, match length,
  and a truncated SHA-256 fingerprint for deduplication.
- Validates candidate payment card numbers with the Luhn checksum to reduce false positives.

Usage example:
    python3 scripts/04_api_openapi/har_sensitive_data_detector.py \
        --input traffic.har --format json --fail-on-findings

Limitations & false-positive notes:
- Pattern detection highlights potential over-exposure or leakage in captured test traffic;
  confirm data classification and whether captured fixtures contain synthetic data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "har_sensitive_data_detector"
TOOL_VERSION = "0.1.0"

PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("HAR-DATA-JWT", "high", "CWE-200", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT token observed in traffic (redacted)"),
    ("HAR-DATA-AWS-KEY", "critical", "CWE-798", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS-style access key ID observed (redacted)"),
    ("HAR-DATA-GITHUB-TOKEN", "critical", "CWE-798", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub-style token observed (redacted)"),
    ("HAR-DATA-PRIVATE-KEY", "critical", "CWE-321", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "PEM private key header observed in response (redacted)"),
    ("HAR-DATA-BEARER-IN-BODY", "high", "CWE-200", re.compile(r'"(?:access_token|refresh_token|id_token|client_secret|api_key)"\s*:\s*"[^"]{12,}"', re.I), "Sensitive credential JSON field returned in body (redacted)"),
    ("HAR-DATA-PASSWORD-HASH", "high", "CWE-200", re.compile(r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$"), "Password hash exposed in HTTP response (redacted)"),
    ("HAR-DATA-SSN-LIKE", "high", "CWE-359", re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "US SSN-formatted value observed (redacted)"),
    ("HAR-DATA-EMAIL", "low", "CWE-200", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "Email address observed in response (redacted)"),
    ("HAR-DATA-STACKTRACE", "medium", "CWE-209", re.compile(r"(?:Traceback \(most recent call last\):|at [A-Za-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)|Fatal error:.*in\s+/[^\n]+on line \d+)"), "Stack trace leaked in HTTP response body"),
]
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SENSITIVE_QUERY_KEYS = {"token", "access_token", "id_token", "api_key", "apikey", "secret", "password", "passwd", "jwt", "session"}


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", errors="ignore")).hexdigest()[:12]


def scan_har(har: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (har.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR JSON must contain a 'log.entries' array.")

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    entries_scanned = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entries_scanned += 1
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        parsed = urlparse(str(req.get("url", "")))
        endpoint = f"{parsed.scheme}://{parsed.hostname or 'unknown'}{parsed.path or '/'}" if parsed.hostname else str(req.get("url", "unknown")).split("?", 1)[0]

        # 1. Sensitive query parameter keys (names only!)
        for qp in req.get("queryString") or []:
            if isinstance(qp, dict) and str(qp.get("name", "")).lower() in SENSITIVE_QUERY_KEYS and qp.get("value"):
                fp = _fingerprint(str(qp.get("value")))
                key = ("HAR-DATA-QUERY-CREDENTIAL", endpoint, str(qp["name"]).lower())
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule_id="HAR-DATA-QUERY-CREDENTIAL",
                            title=f"Sensitive query parameter '{qp['name']}' carries value (redacted)",
                            severity="high",
                            status="potential",
                            target=endpoint,
                            description="Credentials in query strings leak via proxy logs, browser history, and Referer headers.",
                            remediation="Move credentials into Authorization headers or request bodies.",
                            cwe="CWE-598",
                            confidence="high",
                            evidence={"param": str(qp["name"]), "value_len": len(str(qp["value"])), "sha256_prefix": fp},
                        )
                    )

        # 2. Response body scanning (always strictly redacted)
        body = str(((resp.get("content") or {}).get("text") or ""))
        if not body:
            continue
        # Cap body inspection per entry to avoid memory issues on binary/media dumps
        sample = body[:500_000]
        for rule_id, sev, cwe, pat, title in PATTERNS:
            for m in pat.finditer(sample):
                fp = _fingerprint(m.group(0))
                key = (rule_id, endpoint, fp)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        status="potential",
                        target=endpoint,
                        description=f"Matched pattern '{rule_id}' in HTTP response body; raw value strictly redacted.",
                        remediation="Remove unnecessary secrets/PII from responses, enforce strict DTOs, and rotate leaked credentials.",
                        cwe=cwe,
                        confidence="high" if rule_id in {"HAR-DATA-AWS-KEY", "HAR-DATA-GITHUB-TOKEN", "HAR-DATA-PRIVATE-KEY", "HAR-DATA-PASSWORD-HASH", "HAR-DATA-STACKTRACE"} else "medium",
                        evidence={"location": "response.body", "match_len": len(m.group(0)), "sha256_prefix": fp},
                        false_positive_notes="Synthetic fixture data or intentionally returned user-own tokens may match.",
                    )
                )
                break  # Cap 1 sample per rule per endpoint

        # 3. Luhn-validated payment card candidates
        for m in CARD_RE.finditer(sample):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_ok(digits):
                fp = _fingerprint(digits)
                key = ("HAR-DATA-CARD-LUHN", endpoint, fp)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule_id="HAR-DATA-CARD-LUHN",
                            title="Luhn-valid payment card candidate in response body (redacted)",
                            severity="high",
                            status="potential",
                            target=endpoint,
                            description="A 13-19 digit string passing Luhn checksum appeared in response content (value redacted).",
                            remediation="Mask card numbers (last 4 digits only) and confirm PCI-DSS scoping.",
                            cwe="CWE-359",
                            confidence="medium",
                            evidence={"location": "response.body", "digit_count": len(digits), "sha256_prefix": fp},
                            false_positive_notes="Long numeric order/tracking IDs can occasionally pass Luhn validation.",
                        )
                    )
                break

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "entries_scanned": entries_scanned,
            "values_redacted": True,
        },
        limitations=["Never echoes matched raw secrets/PII; inspects up to 500 KB per response body."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect redacted PII/token/secret exposures in HAR files.")
    parser.add_argument("--input", required=True, help="Path to HAR file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("HAR file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("HAR root must be a JSON object.")
        report = scan_har(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid HAR JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
