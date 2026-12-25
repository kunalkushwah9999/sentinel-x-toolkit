#!/usr/bin/env python3
"""Offline HAR BOLA/IDOR manual-review queue builder (strictly redacted, zero probing!).

Scans local HAR JSON captures to highlight authenticated API endpoints where:
- Path contains dynamic IDs (`{int}`, `{uuid}`, `{hex24}`) OR query contains `id`/`user_id`/`order_id`
- AND the JSON response exposes sensitive field NAMES (`email`, `phone`, `address`, `balance`,
  `ssn`, `invoice`, `card`, `role`, `salary`, `token`) — values are NEVER emitted!

Produces a clean ranked list for authorized **two-synthetic-test-account** ownership verification!

Usage example:
    python3 scripts/13_web_api_elite/har_idor_review_queue_builder.py --input session.har --format json

Limitations & false-positive notes:
- Strictly offline prioritization only; never enumerates IDs or claims a vulnerability exists.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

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

TOOL_NAME = "har_idor_review_queue_builder"
TOOL_VERSION = "0.1.0"
ID_SEG_RE = re.compile(r"^(?:\d+|[0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
ID_QUERY_RE = re.compile(r"(?:^id$|_id$|Id$)", re.I)
SENS_KEYS = {"email", "phone", "mobile", "address", "balance", "ssn", "invoice", "salary", "pan", "aadhaar", "credit_card", "card_number", "role", "token", "secret"}


def _collect_keys(obj: Any, found: set[str], depth: int = 0) -> None:
    if depth > 4:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in SENS_KEYS:
                found.add(kl)
            _collect_keys(v, found, depth + 1)
    elif isinstance(obj, list) and obj:
        _collect_keys(obj[0], found, depth + 1)


def _template_path(path: str) -> tuple[str, bool]:
    has_id = False
    out = []
    for seg in path.split("/"):
        if ID_SEG_RE.match(seg):
            out.append("{id}")
            has_id = True
        else:
            out.append(seg)
    return "/".join(out) or "/", has_id


def build_queue(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (data.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR JSON: missing log.entries.")

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        req = e.get("request") or {}
        resp = e.get("response") or {}
        req_hdrs = {str(h.get("name") or "").lower(): str(h.get("value") or "") for h in (req.get("headers") or []) if isinstance(h, dict)}
        if not (req_hdrs.get("authorization") or req_hdrs.get("cookie")):
            continue
        method = str(req.get("method") or "GET").upper()
        p = urlparse(str(req.get("url") or ""))
        tmpl, path_has_id = _template_path(p.path or "/")
        query_id_names = sorted({k for k, _ in parse_qsl(p.query) if ID_QUERY_RE.search(k)})
        if not (path_has_id or query_id_names):
            continue
        text = str(((resp.get("content")) or {}).get("text") or "")
        sens_found: set[str] = set()
        if text.lstrip().startswith(("{", "[")):
            try:
                _collect_keys(json.loads(text), sens_found)
            except json.JSONDecodeError:
                pass
        if not sens_found:
            continue
        key = (str(p.hostname or ""), method, tmpl)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Finding(
                rule_id="BOLA-REVIEW-CANDIDATE",
                title=f"High-priority BOLA/IDOR review candidate: {method} {tmpl}",
                severity="medium",
                status="potential",
                target=f"{p.hostname}{tmpl}",
                description=f"Authenticated endpoint takes ID parameter(s) and exposes sensitive field name(s) {sorted(sens_found)} (all values redacted).",
                remediation="Verify object ownership server-side using two dedicated authorized synthetic test accounts (User A vs User B).",
                cwe="CWE-639",
                confidence="medium",
                evidence={"query_id_params": query_id_names, "sensitive_field_names": sorted(sens_found), "values_redacted": True},
                false_positive_notes="Candidate list only — never implies a confirmed vulnerability until authorized ownership testing proves cross-account access.",
            )
        )
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-har-idor-queue", target, started, utc_now_iso(), findings, {"entries_scanned": len(entries), "candidates_found": len(findings), "values_redacted": True}, ["Offline HAR prioritization only; zero ID values or response data are emitted."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build a redacted BOLA/IDOR manual-review queue from local HAR exports.")
    parser.add_argument("--input", required=True, help="HAR JSON file.")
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
        report = build_queue(json.loads(path.read_text(encoding="utf-8")), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid HAR file: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
