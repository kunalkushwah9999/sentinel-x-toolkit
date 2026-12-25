#!/usr/bin/env python3
"""Inspect HAR session captures of checkout/wallet/coupon/subscription flows offline.

Surfaces WSTG-BUSL business-logic review candidates from real browser/Burp-exported HAR flows:
- Client-sent `price`, `total`, `discount`, `currency`, `balance`, `role`, `plan`, `is_paid`,
  `coupon_value` fields in POST/PUT/PATCH JSON bodies (values strictly redacted!)
- Duplicate sequential mutations to payment/redeem/order/transfer paths lacking `Idempotency-Key`
- Negative or zero `quantity`/`amount` values observed in test traffic
- Checkout/confirm steps appearing without a preceding payment/verify step in sequence

Privacy & safety guarantee:
- NEVER echoes cookies, Authorization headers, card values, emails, or raw body secrets.

Usage example:
    python3 scripts/13_web_api_elite/har_business_logic_reviewer.py \
        --input checkout.har --format json --fail-on-findings

Limitations & false-positive notes:
- Reflects only requests recorded in the HAR; client-sent `price` may be ignored server-side
  (verify with authorized synthetic test account!).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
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

TOOL_NAME = "har_business_logic_reviewer"
TOOL_VERSION = "0.1.0"

TRUST_KEYS = re.compile(r"^(?:price|unit_?price|total|sub_?total|discount|discount_?amount|coupon_?value|balance|credit|is_?paid|payment_?status|role|is_?admin|plan|currency)$", re.I)
QTY_KEYS = re.compile(r"^(?:qty|quantity|amount|count|units|seats)$", re.I)
TX_PATH_RE = re.compile(r"/(checkout|pay|payment|order|transfer|refund|redeem|coupon|voucher|withdraw|subscription|confirm)(?:/|$)", re.I)
CONFIRM_RE = re.compile(r"/(confirm|complete|finalize|fulfill|ship)(?:/|$)", re.I)
PAY_STEP_RE = re.compile(r"/(pay|payment|charge|stripe|paypal|razorpay|checkout/session|authorize)(?:/|$)", re.I)


def _walk_json(obj: Any, prefix: str = "") -> list[tuple[str, str, Any]]:
    pairs: list[tuple[str, str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                pairs.extend(_walk_json(v, full))
            else:
                pairs.append((str(k), full, v))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:10]):
            pairs.extend(_walk_json(item, f"{prefix}[{idx}]"))
    return pairs


def review_har(har: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (har.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR must contain 'log.entries' array.")

    findings: list[Finding] = []
    mutation_counts: Counter[str] = Counter()
    seen_pay_step = False
    mutations_inspected = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        method = str(req.get("method", "")).upper()
        parsed = urlparse(str(req.get("url", "")))
        path = parsed.path or "/"
        label = f"{method} {path}"
        if PAY_STEP_RE.search(path):
            seen_pay_step = True
        if method not in {"POST", "PUT", "PATCH"}:
            continue
        mutations_inspected += 1
        hdrs = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (req.get("headers") or []) if isinstance(h, dict)}
        has_idem = any("idempoten" in k for k in hdrs)

        if TX_PATH_RE.search(path):
            mutation_counts[label] += 1
            if not has_idem:
                findings.append(Finding("HAR-BUSL-NO-IDEMPOTENCY", f"Transactional request lacks Idempotency-Key header: {label}", "medium", "potential", label, "Verify duplicate/concurrent requests cannot execute the transaction twice (WSTG-BUSL-04/05).", "Enforce atomic idempotency keys server-side.", "CWE-362", "medium"))

        if CONFIRM_RE.search(path) and not seen_pay_step:
            findings.append(Finding("HAR-BUSL-SEQUENCE-GAP", f"Confirmation endpoint hit without earlier payment step in HAR: {label}", "info", "potential", label, "Confirm workflow enforces server-side payment completion before fulfillment (WSTG-BUSL-06).", "Verify state-machine transitions server-side (ignore client navigation order).", "CWE-841", "low"))

        raw_text = str(((req.get("postData") or {}).get("text") or "")).strip()
        if raw_text.startswith(("{", "[")):
            try:
                body = json.loads(raw_text)
                for leaf, full, val in _walk_json(body):
                    if TRUST_KEYS.match(leaf):
                        findings.append(Finding("HAR-BUSL-CLIENT-TRUST-PARAM", f"Client POST body includes server-authoritative field '{full}' ({label})", "high", "potential", label, "Verify backend ignores client-supplied price/total/discount/role/status values (value redacted).", "Recompute pricing, currency, discounts, and role strictly on the server.", "CWE-602", "medium", evidence={"field": full, "value_redacted": True}))
                    if QTY_KEYS.match(leaf) and isinstance(val, (int, float)) and not isinstance(val, bool) and val <= 0:
                        findings.append(Finding("HAR-BUSL-NONPOSITIVE-QTY", f"Non-positive numeric value observed for '{full}' ({label})", "high", "verified", label, "Zero or negative quantity/amount submitted in captured flow; verify backend rejected it.", "Reject non-positive amounts/quantities strictly server-side.", "CWE-20", "high", evidence={"field": full, "is_negative": val < 0}))
            except json.JSONDecodeError:
                pass

    for label, cnt in mutation_counts.items():
        if cnt >= 2:
            findings.append(Finding("HAR-BUSL-DUPLICATE-MUTATION", f"Transactional endpoint invoked {cnt} times in single HAR flow: {label}", "low", "potential", label, "Confirm server prevents duplicate order/coupon/refund execution.", "Implement idempotency keys and unique transaction constraints.", "CWE-362", "medium", evidence={"count": cnt}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-har-busl",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"entries_total": len(entries), "mutations_inspected": mutations_inspected, "values_redacted": True},
        limitations=["Passive HAR review only; cannot prove backend accepts tampered values without authorized synthetic-account testing."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Review HAR checkout/wallet/coupon flows for WSTG-BUSL risks offline.")
    parser.add_argument("--input", required=True, help="HAR file path.")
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
            raise ValueError("HAR root must be an object.")
        report = review_har(data, str(path))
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
