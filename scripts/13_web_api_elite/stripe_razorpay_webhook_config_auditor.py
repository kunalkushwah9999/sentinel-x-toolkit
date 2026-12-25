#!/usr/bin/env python3
"""Static Stripe / Razorpay payment-webhook verification & idempotency auditor (CWE-345/294).

Checks handlers integrating Stripe or Razorpay webhooks offline:
- Missing `constructEvent` / `validateWebhookSignature` / `verify_webhook_signature`
- Parsing JSON body globally without `express.raw` / `get_data()` raw bytes before verifying
- Missing event-ID deduplication (`event.id`, `processed_events`, `idempotency`)

Usage example:
    python3 scripts/13_web_api_elite/stripe_razorpay_webhook_config_auditor.py --input ./billing --format json

Limitations & false-positive notes:
- Static module review only; upstream API-gateway verification is not visible.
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

TOOL_NAME = "stripe_razorpay_webhook_config_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".go", ".java"}
CTX_RE = re.compile(r"(?:stripe-signature|x-razorpay-signature|stripe.*webhook|razorpay.*webhook)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not (CTX_RE.search(content) or ("webhook" in rel.lower() and re.search(r"stripe|razorpay", content + " " + rel, re.I))):
        return []
    findings: list[Finding] = []
    if not re.search(r"(?:constructEvent|construct_event|validateWebhookSignature|verify_webhook_signature|hmac\.compare_digest)", content, re.I):
        findings.append(Finding("PAYWH-NO-VENDOR-VERIFY", "Stripe/Razorpay webhook handler lacks visible SDK signature verification", "critical", "potential", rel, "Unverified payment webhooks allow forged payment-success events (CWE-345).", "Verify signatures using official SDK helpers (`stripe.webhooks.constructEvent`, `validateWebhookSignature`).", "CWE-345", "high"))
    if not re.search(r"(?:express\.raw|rawBody|request\.get_data|request\.body\b.*Buffer|php://input)", content, re.I):
        findings.append(Finding("PAYWH-NO-RAW-BODY", "Payment webhook handler lacks visible raw-body access", "medium", "potential", rel, "Signature verification must operate on unmodified raw request bytes.", "Use `express.raw({type: 'application/json'})` / `request.get_data()` before parsing JSON.", "CWE-345", "medium"))
    if not re.search(r"(?:processed_event|event_id|event\.id|idempoten|dedup|seen_event)", content, re.I):
        findings.append(Finding("PAYWH-NO-EVENT-DEDUP", "Payment webhook lacks visible event-ID idempotency/deduplication", "medium", "potential", rel, "Retried webhooks without event-ID tracking can double-credit wallets or duplicate orders.", "Persist processed event IDs with a unique DB constraint before fulfilling.", "CWE-294", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static payment-webhook review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Stripe/Razorpay webhook signature and idempotency auditor.")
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
