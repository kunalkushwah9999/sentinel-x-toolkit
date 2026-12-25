#!/usr/bin/env python3
"""Audit HTTP Cache-Control / Pragma / Vary headers on captured responses.

Usage example:
    python3 scripts/02_http_web/cache_control_auditor.py --input responses.json --format json

Input JSON format (object or list):
    [{"url": "https://app.example.test/api/profile",
      "authenticated": true,
      "response_headers": {"Cache-Control": "public, max-age=3600"}}]

Limitations & false-positive notes:
- Offline capture analysis only; cannot inspect CDN surrogate-control rules
  not reflected in response headers.
- Public static assets (JS/CSS/images) are safely cacheable when unauthenticated.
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

TOOL_NAME = "cache_control_auditor"
TOOL_VERSION = "0.1.0"

SENSITIVE_PATH_HINTS = ("/api/", "/account", "/profile", "/admin", "/auth", "/token", "/me", "/billing", "/settings")


def _hdrs(raw: dict[str, Any]) -> dict[str, str]:
    return {str(k).strip().lower(): (str(v[0]) if isinstance(v, list) else str(v)).strip() for k, v in raw.items()}


def audit_cache_records(records: list[dict[str, Any]], target_label: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            raise ValueError(f"Record #{idx} must be an object.")
        url = str(rec.get("url", f"record-{idx}"))
        headers = _hdrs(rec.get("response_headers") or {})
        cc = headers.get("cache-control", "").lower()
        cc_tokens = {t.strip().split("=", 1)[0] for t in cc.split(",") if t.strip()}
        has_set_cookie = "set-cookie" in headers
        auth_flagged = bool(rec.get("authenticated")) or any(h in url.lower() for h in SENSITIVE_PATH_HINTS)

        if not auth_flagged and not has_set_cookie:
            continue

        if "public" in cc_tokens:
            findings.append(
                Finding(
                    rule_id="CACHE-PUBLIC-ON-SENSITIVE",
                    title="Cache-Control: public set on authenticated/sensitive endpoint",
                    severity="high",
                    status="potential",
                    target=url,
                    description=f"Shared proxies/CDNs may cache response data (`Cache-Control: {cc}`).",
                    remediation="Send `Cache-Control: no-store` (or `private, no-cache`) on personalized/authenticated responses.",
                    cwe="CWE-524",
                    confidence="high" if rec.get("authenticated") else "medium",
                    false_positive_notes="Path heuristic may match intentionally public API catalog endpoints.",
                )
            )
        elif "no-store" not in cc_tokens:
            sev = "medium" if (rec.get("authenticated") or has_set_cookie) else "low"
            findings.append(
                Finding(
                    rule_id="CACHE-MISSING-NO-STORE",
                    title="Sensitive/authenticated response lacks Cache-Control: no-store",
                    severity=sev,
                    status="potential",
                    target=url,
                    description=f"Observed Cache-Control: {cc!r} (set_cookie={has_set_cookie}).",
                    remediation="Add `Cache-Control: no-store` and `Pragma: no-cache` for sensitive data and auth responses.",
                    cwe="CWE-525",
                    confidence="high" if rec.get("authenticated") else "medium",
                    false_positive_notes="Public endpoints under `/api/` may intentionally use short `private` or `max-age` caching.",
                )
            )

        if "s-maxage" in cc_tokens:
            findings.append(
                Finding(
                    rule_id="CACHE-SMAXAGE-ON-SENSITIVE",
                    title="Shared-cache directive `s-maxage` present on sensitive endpoint",
                    severity="high",
                    status="potential",
                    target=url,
                    description="`s-maxage` instructs shared CDN caches to store the response.",
                    remediation="Remove `s-maxage` on user-specific responses and enforce `no-store`.",
                    cwe="CWE-524",
                    confidence="medium",
                )
            )

        if has_set_cookie and "no-store" not in cc_tokens and "private" not in cc_tokens:
            vary = headers.get("vary", "").lower()
            if "cookie" not in vary:
                findings.append(
                    Finding(
                        rule_id="CACHE-SET-COOKIE-RISK",
                        title="Response sets cookie without private/no-store caching restrictions",
                        severity="high",
                        status="verified",
                        target=url,
                        description="Caches storing a `Set-Cookie` header risk serving one user's session cookie to another.",
                        remediation="Add `Cache-Control: no-store` or `private` on any response issuing cookies.",
                        cwe="CWE-524",
                        confidence="high",
                    )
                )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target_label,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"records_analyzed": len(records)},
        limitations=[
            "Does not inspect CDN edge-cache bypass rules not emitted in response headers.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTTP caching headers on captured responses.")
    parser.add_argument("--input", required=True, help="JSON file (object or array of capture objects).")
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
        raw = json.loads(path.read_text(encoding="utf-8"))
        records = [raw] if isinstance(raw, dict) else raw
        if not isinstance(records, list):
            raise ValueError("JSON input must be an object or array of objects.")
        report = audit_cache_records(records, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
