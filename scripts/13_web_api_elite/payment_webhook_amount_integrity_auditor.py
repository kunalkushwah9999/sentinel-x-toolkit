#!/usr/bin/env python3
"""Static business-logic auditor for checkout & payment integrity (CWE-840 / CWE-602).

Inspects Python/JS/TS/Java/PHP/Ruby payment/checkout code (Stripe/Razorpay/PayPal/generic):
- Trusting client-supplied `amount`, `price`, `unit_amount`, `total`, `discount`, or `currency`
  directly from `req.body` / `request.json` / `request.data` when creating payment intents/orders
- Missing `idempotencyKey` / `idempotency_key` on charge/refund/payout creation calls
- Fulfilling orders from client redirect success parameters instead of verified webhook `paid` status
- Accepting negative/zero quantity or missing positive amount check

Usage example:
    python3 scripts/13_web_api_elite/payment_webhook_amount_integrity_auditor.py --input ./billing --format json

Limitations & false-positive notes:
- Static heuristics inspect files referencing payment/checkout keywords; server-side catalog
  pricing helpers in separate modules should be verified manually.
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

TOOL_NAME = "payment_webhook_amount_integrity_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java"}
PAY_CTX_RE = re.compile(r"(?:stripe|razorpay|paypal|paymentIntent|payment_intent|checkout|charges\.create|refunds\.create|orders\.create|process_payment)", re.I)

CLIENT_AMOUNT_RE = re.compile(r"""(?:amount|unit_amount|price|total|discount|currency)\s*[:=]\s*(?:req\.body|request\.json|request\.data|request\.POST|params\[)""", re.I)
CLIENT_SUCCESS_RE = re.compile(r"""(?:req\.query\.(?:paid|status|success)|request\.args\.get\(['"](?:paid|status|success)['"]\))""", re.I)
CHARGE_CALL_RE = re.compile(r"""(?:paymentIntents\.create|PaymentIntent\.create|charges\.create|Charge\.create|refunds\.create|Refund\.create|orders\.create)""", re.I)
IDEMPOTENCY_RE = re.compile(r"(?:idempotency_key|idempotencyKey|Idempotency-Key)", re.I)
POS_CHECK_RE = re.compile(r"(?:(?:amount|quantity|qty|count)\s*<=?\s*0|(?:amount|quantity|qty|count)\s*>\s*0|PositiveInteger|gt\s*=\s*0)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not PAY_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if CLIENT_AMOUNT_RE.search(line):
            findings.append(Finding("PAY-CLIENT-TRUSTED-AMOUNT", "Payment amount/price/discount/currency sourced directly from client payload", "critical", "potential", loc, "Trusting client-supplied monetary values enables price/discount tampering (WSTG-BUSL-01 / CWE-602).", "Recompute totals strictly server-side from authoritative catalog prices and coupon records.", "CWE-602", "high"))
        if CLIENT_SUCCESS_RE.search(line):
            findings.append(Finding("PAY-CLIENT-STATUS-TRUST", "Order fulfillment may trust client query payment-status parameter", "high", "potential", loc, "Redirect query flags like `?status=success` can be forged without completing payment.", "Fulfill orders only after verifying signed server-to-server webhook events and expected amount/currency.", "CWE-840", "medium"))
    if CHARGE_CALL_RE.search(content) and not IDEMPOTENCY_RE.search(content):
        findings.append(Finding("PAY-MISSING-IDEMPOTENCY-KEY", "Payment/refund creation module lacks visible idempotency key", "medium", "potential", rel, "Retries or concurrent submits without idempotency keys can trigger duplicate charges or refunds (CWE-841).", "Pass a deterministic per-order `idempotency_key` on payment/refund API requests.", "CWE-841", "medium"))
    if re.search(r"\b(?:amount|quantity)\b", content, re.I) and not POS_CHECK_RE.search(content):
        findings.append(Finding("PAY-NO-POSITIVE-BOUNDS", "Payment handler lacks visible positive amount/quantity check", "medium", "potential", rel, "Missing lower-bound validation risks negative/zero quantity or refund credit logic bugs.", "Assert integer minor-unit amounts and quantities are strictly positive within business bounds.", "CWE-20", "low"))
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
        limitations=["Static source review only; never executes real checkout or payment calls."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static payment and checkout integrity auditor (CWE-840 / CWE-602).")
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
