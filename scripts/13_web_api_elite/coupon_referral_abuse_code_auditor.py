#!/usr/bin/env python3
"""Static business-logic auditor for coupon, promo, gift-card, and referral handlers (CWE-840).

Detects classic WSTG-BUSL promotional-abuse defects offline:
- Self-referral gap: referral reward handler lacking `referrer_id != user_id` / self-check
- Coupon/promo handler missing expiration check (`expir`, `valid_until`, `ends_at`)
- Coupon/promo handler missing single-use / per-user redemption cap (`redeemed`, `used`, `max_uses`, `redemption`)
- Client-supplied `discount`/`reward` amount trusted from request payload

Usage example:
    python3 scripts/13_web_api_elite/coupon_referral_abuse_code_auditor.py --input ./billing --format json

Limitations & false-positive notes:
- Static heuristics inspect single files; cross-service ledger constraints should be reviewed manually.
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

TOOL_NAME = "coupon_referral_abuse_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java", ".go"}
COUPON_RE = re.compile(r"(?:coupon|promo_?code|gift_?card|voucher|apply_?discount)", re.I)
REFERRAL_RE = re.compile(r"(?:referral|referrer|invite_?reward)", re.I)
CLIENT_DISC_RE = re.compile(r"""(?:discount|reward|bonus|credit)\s*[:=]\s*(?:req\.body|request\.json|request\.data|params\[)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    has_coupon = bool(COUPON_RE.search(content))
    has_ref = bool(REFERRAL_RE.search(content))
    if not (has_coupon or has_ref):
        return []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if CLIENT_DISC_RE.search(line):
            findings.append(Finding("BUSL-CLIENT-DISCOUNT-VALUE", "Discount/reward amount sourced from client request body", "critical", "potential", f"{rel}:{idx}", "Client-controlled discounts enable arbitrary price/credit manipulation (CWE-602).", "Look up discount values exclusively server-side from authoritative campaign records.", "CWE-602", "high"))
    if has_coupon and not re.search(r"(?:expir|valid_until|ends_at|active_to)", content, re.I):
        findings.append(Finding("BUSL-COUPON-NO-EXPIRY", "Coupon/promo handler lacks visible expiration check", "medium", "potential", rel, "Missing expiry validation allows expired promo reuse.", "Enforce server-side start/end validity timestamps.", "CWE-840", "low"))
    if has_coupon and not re.search(r"(?:redeemed|already_used|max_uses|usage_count|uses_left|redemption)", content, re.I):
        findings.append(Finding("BUSL-COUPON-NO-REDEMPTION-CAP", "Coupon/promo handler lacks visible per-user or max-use tracking", "high", "potential", rel, "Without atomic redemption caps, coupons may be stacked or reused infinitely (combine with row locks!).", "Enforce unique `(user_id, coupon_id)` constraints inside a DB transaction.", "CWE-840", "medium"))
    if has_ref and not re.search(r"(?:referrer\w*\s*(?:!=|!==|==|===)\s*user\w*|self_refer|same_user)", content, re.I):
        findings.append(Finding("BUSL-SELF-REFERRAL-CHECK-MISSING", "Referral reward module lacks visible self-referral guard", "medium", "potential", rel, "Users referring themselves can mint unlimited bonus credits.", "Block self-referrals (account ID, verified email/phone/device checks) and enforce one-time attribution.", "CWE-840", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static business-logic review only; zero live checkout/promo requests sent."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static coupon, promo, and referral business-logic auditor.")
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
