#!/usr/bin/env python3
"""Static auditor for inbound webhook signature verification & replay defenses (CWE-345/208).

Flags webhook handlers (Stripe/GitHub/Shopify/generic HMAC webhooks) for:
- Missing HMAC/signature verification altogether
- Non-constant-time equality (`==`/`===`/`!=`) instead of `hmac.compare_digest` / `crypto.timingSafeEqual`
- Missing timestamp replay-window check (`timestamp`, `tolerance`, `skew`, `t=`)
- Signing over re-serialized JSON (`json.dumps(req.json)`) instead of raw request body bytes!

Usage example:
    python3 scripts/13_web_api_elite/webhook_hmac_signature_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristic matching files/functions mentioning webhook handling; verify API gateway HMAC
  checks if performed upstream.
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

TOOL_NAME = "webhook_hmac_signature_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go", ".java", ".php", ".rb"}
WEBHOOK_CTX_RE = re.compile(r"(webhook|x-hub-signature|stripe-signature|x-shopify-hmac)", re.I)
VERIFY_RE = re.compile(r"(hmac|constructEvent|verify_signature|verifySignature|signature|compare_digest|timingSafeEqual)", re.I)
TIMING_UNSAFE_RE = re.compile(r"\b(sig(?:nature)?|expected_?sig|computed_?hmac|hmac_?hex)\s*(?:===?|!==?)\s*", re.I)
CONST_TIME_RE = re.compile(r"(compare_digest|timingSafeEqual|hmac\.Equal|MessageDigest\.isEqual|hash_equals|secure_compare)", re.I)
REPLAY_GUARD_RE = re.compile(r"(timestamp|tolerance|max_age|skew|replay|constructEvent)", re.I)
RESERIALIZED_RE = re.compile(r"(?:json\.dumps\s*\(\s*request\.|JSON\.stringify\s*\(\s*req\.body)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not WEBHOOK_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    if not VERIFY_RE.search(content):
        findings.append(Finding("WEBHOOK-NO-SIGNATURE-CHECK", "Webhook handler lacks visible HMAC/signature verification", "high", "potential", rel, "Unverified webhooks allow attackers to forge payment, order, or CI events (CWE-345).", "Verify HMAC signatures over the raw request body using vendor SDKs or constant-time digest checks.", "CWE-345", "medium"))
    else:
        for idx, line in enumerate(content.splitlines(), 1):
            if line.lstrip().startswith(("#", "//", "/*", "*")):
                continue
            if TIMING_UNSAFE_RE.search(line) and not CONST_TIME_RE.search(content):
                findings.append(Finding("WEBHOOK-NON-CONST-COMPARE", "Webhook signature compared without constant-time helper", "medium", "potential", f"{rel}:{idx}", "Using `==`/`===` on HMAC signatures risks timing side-channel leaks (CWE-208).", "Use `hmac.compare_digest()` / `crypto.timingSafeEqual()` / `hmac.Equal()`.", "CWE-208", "high"))
            if RESERIALIZED_RE.search(line):
                findings.append(Finding("WEBHOOK-RESERIALIZED-BODY", "Webhook HMAC may sign re-serialized JSON instead of raw body bytes", "low", "potential", f"{rel}:{idx}", "Re-serializing JSON alters whitespace/key order and causes brittle/bypassable signature checks.", "Compute HMAC over exact raw request bytes (`request.get_data()` / `req.rawBody`).", "CWE-345", "medium"))
        if not REPLAY_GUARD_RE.search(content):
            findings.append(Finding("WEBHOOK-NO-REPLAY-WINDOW", "Webhook handler lacks visible timestamp replay-window check", "low", "potential", rel, "Signed webhooks without timestamp freshness checks can be replayed if captured.", "Validate signed timestamp header within <= 5-minute tolerance and deduplicate event IDs.", "CWE-294", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static source check only; upstream gateway HMAC validation is not visible."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit inbound webhook handlers for HMAC/replay/constant-time checks.")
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
