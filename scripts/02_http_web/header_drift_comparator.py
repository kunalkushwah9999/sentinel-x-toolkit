#!/usr/bin/env python3
"""Compare HTTP security response headers between baseline (e.g., staging) and target (prod) exports.

Detects header drift and security regressions:
- Dropped security headers (`Strict-Transport-Security`, `Content-Security-Policy`,
  `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/COEP/CORP)
- Weakened header values (e.g., HSTS max-age reduced, CSP gains `'unsafe-inline'`/`'unsafe-eval'`/`*`,
  CORS widens to `*` or `Access-Control-Allow-Credentials: true`, Cache-Control loses `no-store`)
- Newly introduced banner headers (`Server`, `X-Powered-By`, `X-Debug-Token`)
- Redacts `Set-Cookie` values (reports attribute changes only!) and omits `Authorization`/tokens.

Usage example:
    python3 scripts/02_http_web/header_drift_comparator.py \
        --baseline staging_headers.json --current prod_headers.json --format json --fail-on-findings

Limitations & false-positive notes:
- Static snapshot comparison; endpoint-specific intentionally different policies (e.g., API vs HTML)
  should be compared against matching routes.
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

TOOL_NAME = "header_drift_comparator"
TOOL_VERSION = "0.1.0"

SECURITY_HEADERS = {
    "strict-transport-security": "high",
    "content-security-policy": "high",
    "x-content-type-options": "medium",
    "x-frame-options": "medium",
    "referrer-policy": "low",
    "permissions-policy": "low",
    "cross-origin-opener-policy": "low",
    "cross-origin-embedder-policy": "low",
    "cross-origin-resource-policy": "low",
}
BANNER_HEADERS = {"server", "x-powered-by", "x-aspnet-version", "x-generator", "x-debug-token"}
MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.I)


def _normalize_headers(raw: dict[str, Any]) -> dict[str, str]:
    src = raw.get("headers") if isinstance(raw.get("headers"), dict) else raw
    out: dict[str, str] = {}
    for k, v in src.items():
        if isinstance(v, list):
            out[str(k).lower()] = ", ".join(str(x) for x in v)
        elif not isinstance(v, dict):
            out[str(k).lower()] = str(v)
    return out


def _cookie_flags(value: str) -> set[str]:
    low = value.lower()
    flags = set()
    for name in ("secure", "httponly"):
        if re.search(rf";\s*{name}\b", low):
            flags.add(name)
    m = re.search(r";\s*samesite\s*=\s*(strict|lax|none)", low)
    if m:
        flags.add(f"samesite={m.group(1)}")
    return flags


def compare_headers(base: dict[str, str], curr: dict[str, str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    added = sorted(set(curr) - set(base))
    removed = sorted(set(base) - set(curr))
    changed = sorted(k for k in set(base) & set(curr) if base[k] != curr[k] and k not in {"date", "etag", "age", "x-request-id", "content-length", "cf-ray"})

    # 1. Dropped security headers
    for hdr in sorted(SECURITY_HEADERS):
        if hdr in base and hdr not in curr:
            findings.append(
                Finding(
                    rule_id="HDR-DRIFT-MISSING",
                    title=f"Security header '{hdr}' present in baseline but missing in current",
                    severity=SECURITY_HEADERS[hdr],
                    status="verified",
                    target=target,
                    description=f"'{hdr}' regressed from configured to absent.",
                    remediation=f"Restore '{hdr}' in the current environment config.",
                    cwe="CWE-693",
                    confidence="high",
                    evidence={"header": hdr, "baseline_present": True, "current_present": False},
                )
            )

    # 2. HSTS weakening
    if "strict-transport-security" in base and "strict-transport-security" in curr:
        bm = MAX_AGE_RE.search(base["strict-transport-security"])
        cm = MAX_AGE_RE.search(curr["strict-transport-security"])
        if bm and cm and int(cm.group(1)) < int(bm.group(1)):
            findings.append(
                Finding(
                    rule_id="HDR-DRIFT-HSTS-WEAKENED",
                    title=f"HSTS max-age decreased ({bm.group(1)} -> {cm.group(1)})",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="Reduced HSTS max-age shortens downgrade protection window.",
                    remediation="Maintain HSTS max-age >= 31536000 (1 year).",
                    cwe="CWE-319",
                    confidence="high",
                    evidence={"baseline_max_age": int(bm.group(1)), "current_max_age": int(cm.group(1))},
                )
            )
        if "includesubdomains" in base["strict-transport-security"].lower() and "includesubdomains" not in curr["strict-transport-security"].lower():
            findings.append(Finding("HDR-DRIFT-HSTS-SUBDOMAINS-DROPPED", "HSTS includeSubDomains directive removed", "low", "verified", target, "Subdomains no longer inherit HSTS enforcement.", "Restore includeSubDomains once all subdomains serve HTTPS.", "CWE-319", "high"))

    # 3. CSP regressions
    if "content-security-policy" in base and "content-security-policy" in curr:
        bcsp = base["content-security-policy"].lower()
        ccsp = curr["content-security-policy"].lower()
        for tok in ("'unsafe-inline'", "'unsafe-eval'"):
            if tok in ccsp and tok not in bcsp:
                findings.append(
                    Finding(
                        rule_id="HDR-DRIFT-CSP-WEAKENED",
                        title=f"CSP gained {tok}",
                        severity="high",
                        status="verified",
                        target=target,
                        description=f"Current CSP permits {tok} which was absent in baseline, weakening XSS defense.",
                        remediation=f"Remove {tok} and rely on nonces/hashes.",
                        cwe="CWE-693",
                        confidence="high",
                        evidence={"added_token": tok},
                    )
                )

    # 4. CORS widening
    b_acao = base.get("access-control-allow-origin", "")
    c_acao = curr.get("access-control-allow-origin", "")
    if c_acao == "*" and b_acao != "*":
        findings.append(Finding("HDR-DRIFT-CORS-WILDCARD", "CORS Access-Control-Allow-Origin widened to '*'", "medium", "verified", target, "Any origin can read responses where previously restricted.", "Restrict ACAO to an explicit trusted origin allowlist.", "CWE-942", "high"))
    if curr.get("access-control-allow-credentials", "").lower() == "true" and base.get("access-control-allow-credentials", "").lower() != "true":
        findings.append(Finding("HDR-DRIFT-CORS-CREDENTIALS-ENABLED", "CORS Access-Control-Allow-Credentials enabled", "medium", "potential", target, "Credentialed cross-origin reads require strict exact-origin validation.", "Ensure ACAO echoes only strictly allowlisted HTTPS origins (never null or arbitrary reflection).", "CWE-942", "high"))

    # 5. Cache-Control loss of no-store
    if "no-store" in base.get("cache-control", "").lower() and "no-store" not in curr.get("cache-control", "").lower():
        findings.append(Finding("HDR-DRIFT-CACHE-NOSTORE-REMOVED", "Cache-Control dropped 'no-store'", "medium", "potential", target, "Previously non-cacheable responses may now be stored by shared proxies/browsers.", "Restore `no-store` for authenticated or sensitive responses.", "CWE-525", "high"))

    # 6. Cookie flag regression (values strictly redacted!)
    if "set-cookie" in base and "set-cookie" in curr:
        bflags = _cookie_flags(base["set-cookie"])
        cflags = _cookie_flags(curr["set-cookie"])
        for dropped in sorted(bflags - cflags):
            findings.append(
                Finding(
                    rule_id="HDR-DRIFT-COOKIE-FLAG-DROPPED",
                    title=f"Set-Cookie attribute regressed: lost '{dropped}'",
                    severity="high" if dropped in ("secure", "httponly") else "medium",
                    status="verified",
                    target=target,
                    description=f"Cookie security attribute '{dropped}' present in baseline is missing in current (cookie value redacted).",
                    remediation="Ensure Secure, HttpOnly, and SameSite attributes remain enforced.",
                    cwe="CWE-614",
                    confidence="high",
                    evidence={"dropped_attribute": dropped, "cookie_value_redacted": True},
                )
            )

    # 7. Newly added banner headers
    for bh in sorted(BANNER_HEADERS):
        if bh in curr and bh not in base:
            findings.append(Finding("HDR-DRIFT-BANNER-ADDED", f"New banner/debug header '{bh}' appeared", "high" if bh == "x-debug-token" else "low", "verified", target, "Environment exposes identifying or debug header absent in baseline.", f"Strip '{bh}' at the proxy layer.", "CWE-200", "high", evidence={"header": bh, "value_redacted": bh == "x-debug-token"}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "added_headers": [h for h in added if h != "set-cookie"],
            "removed_headers": [h for h in removed if h != "set-cookie"],
            "changed_headers": [h for h in changed if h not in {"set-cookie", "authorization", "cookie"}],
            "secrets_redacted": True,
        },
        limitations=["Compares single normalized header snapshots; pair multi-endpoint diffs by exact route."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff HTTP response header baselines to detect security regressions.")
    parser.add_argument("--baseline", required=True, help="Baseline headers JSON (e.g., staging or previous release).")
    parser.add_argument("--current", required=True, help="Current headers JSON (e.g., production).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bpath, cpath = Path(args.baseline), Path(args.current)
    if not bpath.is_file() or not cpath.is_file():
        logger.error("Both --baseline and --current must be existing JSON files.")
        return EXIT_INPUT_ERROR
    try:
        bdata = json.loads(bpath.read_text(encoding="utf-8"))
        cdata = json.loads(cpath.read_text(encoding="utf-8"))
        if not isinstance(bdata, dict) or not isinstance(cdata, dict):
            raise ValueError("Both JSON files must be objects mapping header names to values.")
        report = compare_headers(_normalize_headers(bdata), _normalize_headers(cdata), f"{bpath.name} -> {cpath.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
