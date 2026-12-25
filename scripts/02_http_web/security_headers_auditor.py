#!/usr/bin/env python3
"""Audit HTTP security response headers against OWASP recommendations.

Supports two modes:
1. Offline (default): analyze a raw header dump or JSON file (`--input`).
2. Active scoped: perform a single read-only HEAD/GET request (`--url`) with
   `--scope` and `--confirm-authorized`.

Usage example:
    python3 scripts/02_http_web/security_headers_auditor.py --input headers.json --format json
    python3 scripts/02_http_web/security_headers_auditor.py \
        --url https://app.example.test/ --scope examples/scope.example.json --confirm-authorized

Limitations & false-positive notes:
- Missing security headers do not automatically prove exploitability; impact
  depends on endpoint content type (e.g., JSON API vs HTML page) and reverse
  proxy layering.
- Header checks on a single route may miss route-specific overrides.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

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

TOOL_NAME = "security_headers_auditor"
TOOL_VERSION = "0.1.0"

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


def parse_headers_file(path: Path) -> tuple[str, dict[str, list[str]]]:
    text = path.read_text(encoding="utf-8")
    target = str(path)
    headers: dict[str, list[str]] = {}

    stripped = text.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError("JSON header file must be an object")
        if "headers" in data and isinstance(data["headers"], dict):
            target = str(data.get("url", target))
            raw_map = data["headers"]
        else:
            raw_map = data
        for key, value in raw_map.items():
            norm_key = str(key).strip().lower()
            if isinstance(value, list):
                headers[norm_key] = [str(v) for v in value]
            else:
                headers[norm_key] = [str(value)]
        return target, headers

    for line in text.splitlines():
        if not line.strip() or line.upper().startswith("HTTP/"):
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        headers.setdefault(key.strip().lower(), []).append(val.strip())
    return target, headers


def audit_headers(headers: dict[str, list[str]], target: str, is_https: bool = True, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    content_type = (headers.get("content-type", [""])[0]).lower()
    is_html = "text/html" in content_type or not content_type

    def first(name: str) -> str | None:
        vals = headers.get(name.lower())
        return vals[0] if vals else None

    # HSTS
    hsts = first("strict-transport-security")
    if is_https:
        if not hsts:
            findings.append(
                Finding(
                    rule_id="HDR-HSTS-MISSING",
                    title="Missing Strict-Transport-Security (HSTS) header",
                    severity="medium",
                    status="potential",
                    target=target,
                    description="HTTPS response does not include Strict-Transport-Security.",
                    remediation="Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` once HTTPS is confirmed across subdomains.",
                    cwe="CWE-319",
                    confidence="high",
                    false_positive_notes="May be injected by an upstream CDN or load balancer not captured in this sample.",
                )
            )
        else:
            lower_hsts = hsts.lower()
            max_age = None
            for part in lower_hsts.split(";"):
                part = part.strip()
                if part.startswith("max-age="):
                    try:
                        max_age = int(part.split("=", 1)[1].strip())
                    except ValueError:
                        max_age = -1
            if max_age is None or max_age < 15_552_000:
                findings.append(
                    Finding(
                        rule_id="HDR-HSTS-WEAK-MAX-AGE",
                        title="HSTS max-age is missing, invalid, or shorter than 180 days",
                        severity="low",
                        status="verified",
                        target=target,
                        description=f"Observed HSTS value: {hsts!r}.",
                        remediation="Increase `max-age` to at least 15552000 (180 days) and preferably 31536000 (1 year).",
                        cwe="CWE-319",
                        confidence="high",
                        evidence={"strict-transport-security": hsts},
                    )
                )

    # X-Content-Type-Options
    xcto = first("x-content-type-options")
    if not xcto or xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                rule_id="HDR-XCTO-MISSING",
                title="Missing or non-standard X-Content-Type-Options header",
                severity="low",
                status="verified" if xcto else "potential",
                target=target,
                description=f"Expected `nosniff`; observed {xcto!r}.",
                remediation="Send `X-Content-Type-Options: nosniff` on all responses.",
                cwe="CWE-16",
                confidence="high",
            )
        )

    # CSP
    csp = first("content-security-policy")
    csp_ro = first("content-security-policy-report-only")
    if is_html and not csp:
        findings.append(
            Finding(
                rule_id="HDR-CSP-MISSING",
                title="Missing enforcing Content-Security-Policy header",
                severity="medium",
                status="potential",
                target=target,
                description=(
                    "Only report-only CSP is present." if csp_ro else "No Content-Security-Policy header was observed."
                ),
                remediation="Deploy a strict enforcing CSP using nonces/hashes and run csp_policy_analyzer.py to validate directives.",
                cwe="CWE-693",
                confidence="high",
                evidence={"report_only_present": bool(csp_ro)},
                false_positive_notes="Non-HTML API endpoints do not generally require script-src CSP directives.",
            )
        )

    # Clickjacking defense
    xfo = first("x-frame-options")
    has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
    if is_html and not xfo and not has_frame_ancestors:
        findings.append(
            Finding(
                rule_id="HDR-FRAME-DEFENSE-MISSING",
                title="Missing clickjacking defense (X-Frame-Options or CSP frame-ancestors)",
                severity="medium",
                status="potential",
                target=target,
                description="Neither X-Frame-Options nor CSP frame-ancestors directive was found.",
                remediation="Add `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`) and optionally `X-Frame-Options: DENY`.",
                cwe="CWE-1021",
                confidence="high",
                false_positive_notes="Intentional embeddable widgets require explicit frame-ancestors allowlists.",
            )
        )

    # Referrer-Policy
    if is_html and not first("referrer-policy"):
        findings.append(
            Finding(
                rule_id="HDR-REFERRER-MISSING",
                title="Missing Referrer-Policy header",
                severity="low",
                status="potential",
                target=target,
                description="Browser default referrer behavior may leak path/query context to third-party origins.",
                remediation="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
                cwe="CWE-200",
                confidence="medium",
            )
        )

    # Permissions-Policy
    if is_html and not first("permissions-policy"):
        findings.append(
            Finding(
                rule_id="HDR-PERMISSIONS-MISSING",
                title="Missing Permissions-Policy header",
                severity="info",
                status="potential",
                target=target,
                description="No Permissions-Policy header restricts unused browser capabilities.",
                remediation="Explicitly disable unused features, e.g., `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
                cwe="CWE-693",
                confidence="medium",
            )
        )

    # Cross-Origin Isolation headers
    if is_html and not first("cross-origin-opener-policy"):
        findings.append(
            Finding(
                rule_id="HDR-COOP-MISSING",
                title="Missing Cross-Origin-Opener-Policy header",
                severity="info",
                status="potential",
                target=target,
                description="Cross-Origin-Opener-Policy is absent; consider setting it for process isolation.",
                remediation="Evaluate `Cross-Origin-Opener-Policy: same-origin` (verify OAuth popups first).",
                cwe="CWE-346",
                confidence="low",
                false_positive_notes="Applications relying on cross-origin window.opener flows (e.g., OAuth popups) may require `same-origin-allow-popups`.",
            )
        )

    # Wildcard CORS check (quick signal; deep analysis in cors_config_auditor.py)
    acao = first("access-control-allow-origin")
    acac = first("access-control-allow-credentials")
    if acao and acao.strip() == "*":
        sev = "high" if (acac and acac.strip().lower() == "true") else "low"
        findings.append(
            Finding(
                rule_id="HDR-CORS-WILDCARD",
                title="Wildcard Access-Control-Allow-Origin header present",
                severity=sev,
                status="verified" if sev == "high" else "potential",
                target=target,
                description=f"ACAO='*' (ACAC={acac!r}). Verify whether this endpoint serves non-public data.",
                remediation="Replace wildcard origins with an explicit allowlist and never combine wildcard with credentials.",
                cwe="CWE-942",
                confidence="high" if sev == "high" else "low",
                false_positive_notes="Wildcard ACAO is acceptable for genuinely public, unauthenticated static assets or public APIs.",
            )
        )

    # Information disclosure headers
    for hdr in DISCLOSURE_HEADERS:
        val = first(hdr)
        if val and any(ch.isdigit() for ch in val):
            findings.append(
                Finding(
                    rule_id="HDR-TECH-DISCLOSURE",
                    title=f"Technology version exposed in {hdr} header",
                    severity="info",
                    status="verified",
                    target=target,
                    description=f"Header `{hdr}: {val}` discloses software version details.",
                    remediation=f"Remove or suppress version tokens from the `{hdr}` response header.",
                    cwe="CWE-200",
                    confidence="high",
                    evidence={hdr: val},
                    false_positive_notes="Header banners can be spoofed or benign if patch management is current.",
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
            "header_count": sum(len(v) for v in headers.values()),
            "is_html_assumed": is_html,
            "is_https": is_https,
            "present_headers": sorted(headers.keys()),
        },
        limitations=[
            "Single-response inspection cannot cover route-specific or error-page header differences.",
            "Header presence alone does not guarantee secure policy values; pair with csp_policy_analyzer.py and cors_config_auditor.py.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit HTTP security response headers from a file or authorized scoped URL."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Path to raw HTTP headers file or JSON header map.")
    group.add_argument("--url", help="Authorized scoped URL to inspect via single GET/HEAD.")
    parser.add_argument("--method", choices=("HEAD", "GET"), default="GET", help="HTTP method for --url mode.")
    parser.add_argument("--assume-http", action="store_true", help="Treat offline header capture as plain HTTP.")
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
            target, hdr_map = parse_headers_file(path)
            is_https = not args.assume_http and not target.lower().startswith("http://")
            report = audit_headers(hdr_map, target, is_https=is_https, mode="passive-offline")
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(
                args.url,
                scope=scope,
                category="http_headers",
                authorized=args.confirm_authorized,
                method=args.method,
                timeout=args.timeout,
            )
            hdr_map: dict[str, list[str]] = {}
            for k, v in resp.headers:
                hdr_map.setdefault(k.lower(), []).append(v)
            report = audit_headers(
                hdr_map,
                resp.url,
                is_https=resp.url.lower().startswith("https://"),
                mode="active-scoped",
            )
            report.metadata["http_status"] = resp.status

        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except (OSError, urllib.error.URLError) as exc:
        logger.error("Runtime/network error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
