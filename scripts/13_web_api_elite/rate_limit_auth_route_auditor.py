#!/usr/bin/env python3
"""Static route auditor for missing rate-limiting on sensitive auth/business endpoints (CWE-307).

Flags Flask, FastAPI, Django, and Express route files defining high-risk routes:
- `/login`, `/signin`, `/signup`, `/register`, `/reset`, `/forgot`, `/otp`, `/mfa`, `/verify`,
  `/token`, `/coupon`, `/redeem`, `/checkout`
that lack visible rate-limiting decorators/middleware (`@limiter.limit`, `ratelimit`,
`rateLimit(`, `throttle_classes`, `SlowApi`, `django_ratelimit`).

Usage example:
    python3 scripts/13_web_api_elite/rate_limit_auth_route_auditor.py --input ./routes --format json

Limitations & false-positive notes:
- Gateway/WAF/CDN rate limiting (Cloudflare, Kong, Envoy, Nginx `limit_req`) is not visible
  inside route source files.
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

TOOL_NAME = "rate_limit_auth_route_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs"}
SENSITIVE_ROUTE_RE = re.compile(
    r"""(?:@(?:app|bp|router)\.(?:route|post|put|get)|(?:app|router)\.(?:post|put|get))\s*\(\s*['"]([^'"]*/(?:login|signin|sign-in|signup|register|reset|forgot|otp|mfa|2fa|verify|token|coupon|redeem|voucher|checkout)(?:/|$|['"]))""",
    re.I,
)
LIMITER_RE = re.compile(
    r"(?:limiter\.limit|rateLimit|rate_limit|ratelimit|throttle_classes|SlowAPI|django_ratelimit|express-rate-limit|RateLimiter|checkRateLimit)",
    re.I,
)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    file_has_limiter = bool(LIMITER_RE.search(content))
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        m = SENSITIVE_ROUTE_RE.search(line)
        if not m:
            continue
        route = m.group(1)
        window = "\n".join(lines[max(0, idx - 3):min(len(lines), idx + 3)])
        if not LIMITER_RE.search(window) and not file_has_limiter:
            findings.append(
                Finding(
                    rule_id="RATELIMIT-MISSING-SENSITIVE-ROUTE",
                    title=f"Sensitive route '{route}' lacks visible rate-limiting middleware/decorator",
                    severity="medium",
                    status="potential",
                    target=f"{rel}:{idx + 1}",
                    description=f"Endpoint `{route}` is sensitive to automated abuse (OTP/reset/coupon/login guessing) with no visible rate-limit guard (OWASP API4:2023 / CWE-307).",
                    remediation="Apply strict per-IP AND per-account/device rate limiting, progressive backoff, and anomaly alerting (or verify gateway/WAF rate limits).",
                    cwe="CWE-307",
                    confidence="medium",
                    evidence={"route": route, "line": idx + 1},
                    false_positive_notes="False positive if protected by upstream API gateway, WAF, or global app middleware in another file.",
                )
            )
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
        limitations=["Static route review only; global middleware or edge/WAF rate limits may exist outside the route file."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static route auditor for missing rate limits on sensitive endpoints.")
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
