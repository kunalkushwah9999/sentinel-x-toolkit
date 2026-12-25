#!/usr/bin/env python3
"""Audit OpenAPI 3.x / Swagger 2.0 specs for OWASP WSTG-BUSL business-logic vulnerabilities.

Checks (resolving local `#/` `$ref`s safely with cycle protection):
- Client-supplied monetary/trust fields (`price`, `unit_price`, `total`, `subtotal`, `discount`,
  `balance`, `credit`, `is_paid`, `payment_status`, `role`, `plan`, `subscription_tier`) writable
  in POST/PUT/PATCH request bodies (`WSTG-BUSL-03`, CWE-602)
- Numeric `quantity`/`qty`/`amount`/`count`/`seats` fields lacking `minimum >= 1` or `>= 0`
  (negative-quantity / negative-amount logic bugs, `WSTG-BUSL-01`!)
- Financial/order/transfer/refund/redeem/coupon mutation POST endpoints missing an
  `Idempotency-Key` header parameter (duplicate-transaction / race-condition defense, `WSTG-BUSL-04/05`)
- Workflow `status`/`state` request fields lacking strict `enum` allowlist constraints
- Coupon/referral/trial endpoints missing documented `409`/`429` abuse-limit responses

Usage example:
    python3 scripts/13_web_api_elite/business_logic_openapi_auditor.py \
        --spec openapi.json --format json --fail-on-findings

Limitations & false-positive notes:
- Schema analysis flags high-value review surfaces only; verify authoritative server-side
  calculations and database transaction isolation in backend code or authorized test labs.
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

TOOL_NAME = "business_logic_openapi_auditor"
TOOL_VERSION = "0.1.0"

MONEY_TRUST_RE = re.compile(r"^(?:price|unit_?price|total|sub_?total|grand_?total|discount|discount_?amount|tax|shipping_?fee|balance|credit|wallet_?balance|is_?paid|payment_?status|verified|email_?verified|role|is_?admin|plan|subscription_?tier|referral_?bonus)$", re.I)
QTY_AMOUNT_RE = re.compile(r"^(?:qty|quantity|amount|count|seats|units|credits|transfer_?amount|refund_?amount|points)$", re.I)
STATE_FIELD_RE = re.compile(r"^(?:status|state|workflow_?state|order_?status|approval_?status)$", re.I)
MUTATION_TX_PATH_RE = re.compile(r"/(checkout|pay|payment|payments|transfer|transfers|refund|refunds|order|orders|withdraw|payout|redeem|coupon|voucher|subscription|upgrade|referral|invite|claim)(?:/|$)", re.I)
REPLAY_LIMIT_PATH_RE = re.compile(r"/(redeem|coupon|voucher|referral|claim|trial|bonus|promo|vote|like)(?:/|$)", re.I)
WRITE_METHODS = {"post", "put", "patch"}


def _resolve(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        return None
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def _walk_props(doc: dict[str, Any], sch: Any, visited: set[str], prefix: str) -> list[tuple[str, str, dict[str, Any]]]:
    out: list[tuple[str, str, dict[str, Any]]] = []
    if not isinstance(sch, dict):
        return out
    if "$ref" in sch:
        ref = str(sch["$ref"])
        if ref in visited:
            return out
        res = _resolve(doc, ref)
        return _walk_props(doc, res, visited | {ref}, prefix) if res else out
    for k, v in (sch.get("properties") or {}).items():
        if not isinstance(v, dict):
            continue
        target_v = _resolve(doc, str(v["$ref"])) if "$ref" in v else v
        if isinstance(target_v, dict) and target_v.get("readOnly") is True:
            continue
        full = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(target_v, dict):
            out.append((str(k), full, target_v))
        out.extend(_walk_props(doc, v, visited, full))
    if "items" in sch:
        out.extend(_walk_props(doc, sch["items"], visited, f"{prefix}[]"))
    return out


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger object.")
    return data


def audit_business_logic(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    ops_checked = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") or []
        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in WRITE_METHODS or not isinstance(op, dict):
                continue
            ops_checked += 1
            op_label = f"{ml.upper()} {path_key}"
            raw_params = [*shared_params, *(op.get("parameters") or [])]
            hdr_names: set[str] = set()
            for p in raw_params:
                rp = _resolve(spec, str(p["$ref"])) if isinstance(p, dict) and "$ref" in p else p
                if isinstance(rp, dict) and str(rp.get("in", "")).lower() == "header":
                    hdr_names.add(str(rp.get("name", "")).lower())
            responses = {str(c) for c in (op.get("responses") or {})}

            # 1. Missing idempotency key on financial/transactional mutations
            if ml == "post" and MUTATION_TX_PATH_RE.search(path_key):
                if not any("idempoten" in h for h in hdr_names):
                    findings.append(Finding("BUSL-MISSING-IDEMPOTENCY-KEY", f"Transactional mutation omits Idempotency-Key header: {op_label}", "medium", "potential", op_label, "Without idempotency keys and atomic DB locks, duplicate or concurrent requests risk double-spending or double-redemption (WSTG-BUSL-04/05).", "Require a client-generated `Idempotency-Key` header enforced atomically in database transactions.", "CWE-362", "high", evidence={"path": path_key}))

            # 2. Missing 409/429 abuse-limit response docs on replay-sensitive routes
            if REPLAY_LIMIT_PATH_RE.search(path_key) and not ({"409", "429"} & responses):
                findings.append(Finding("BUSL-MISSING-LIMIT-RESPONSE", f"Limit/redeem route omits HTTP 409/429 responses: {op_label}", "low", "potential", op_label, "One-time/limited-use business actions should enforce single-use uniqueness and document conflict/throttle responses (WSTG-BUSL-05).", "Enforce atomic uniqueness constraints and return 409 Conflict / 429 Too Many Requests.", "CWE-799", "medium"))

            # 3. Inspect writable request body properties
            rb_content = ((op.get("requestBody") or {}).get("content")) or {}
            for media in rb_content.values():
                if not isinstance(media, dict) or "schema" not in media:
                    continue
                for leaf, full, psch in _walk_props(spec, media["schema"], set(), ""):
                    if MONEY_TRUST_RE.match(leaf):
                        findings.append(Finding("BUSL-CLIENT-TRUSTED-FIELD", f"Writable server-authoritative field '{full}' in {op_label}", "high", "potential", op_label, "Accepting prices, totals, discounts, balances, payment status, or roles from client payloads risks price/privilege manipulation (WSTG-BUSL-03 / CWE-602).", "Mark server-derived fields `readOnly: true` and recompute/verify strictly on the backend from authoritative records.", "CWE-602", "high", evidence={"field": full}, false_positive_notes="Admin-only catalog creation endpoints may legitimately write `price`."))
                    if QTY_AMOUNT_RE.match(leaf) and psch.get("type") in {"integer", "number"}:
                        mn = psch.get("minimum")
                        ex_mn = psch.get("exclusiveMinimum")
                        if mn is None and ex_mn is None:
                            findings.append(Finding("BUSL-UNBOUNDED-QUANTITY", f"Numeric field '{full}' lacks minimum bound in {op_label}", "medium", "verified", op_label, "Missing `minimum` enables negative or zero quantity/amount submissions if unvalidated server-side (WSTG-BUSL-01).", "Declare `minimum: 1` (or `exclusiveMinimum: 0`) and enforce strict positive bounds + overflow caps server-side.", "CWE-20", "high", evidence={"field": full}))
                        elif isinstance(mn, (int, float)) and mn < 0:
                            findings.append(Finding("BUSL-NEGATIVE-MINIMUM", f"Numeric field '{full}' permits negative minimum ({mn}) in {op_label}", "high", "verified", op_label, "Negative quantities/amounts can invert financial or credit calculations.", "Raise `minimum` to `>= 0` (or `>= 1` for purchases/transfers).", "CWE-20", "high", evidence={"field": full, "minimum": mn}))
                    if STATE_FIELD_RE.match(leaf) and "enum" not in psch:
                        findings.append(Finding("BUSL-FREEFORM-STATE-TRANSITION", f"Workflow field '{full}' lacks enum constraint in {op_label}", "low", "potential", op_label, "Free-form state fields risk invalid workflow jumps if backend skips state-machine validation (WSTG-BUSL-06).", "Restrict via explicit enum and validate allowed state transitions server-side.", "CWE-841", "medium", evidence={"field": full}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-openapi",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"write_operations_audited": ops_checked},
        limitations=["Schema audit surfaces design-level business logic risks; confirm authoritative server-side enforcement."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI specs for WSTG-BUSL business logic risks.")
    parser.add_argument("--spec", required=True, help="OpenAPI JSON/YAML spec file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_business_logic(load_spec(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
