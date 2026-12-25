#!/usr/bin/env python3
"""Offline Burp Repeater response diff normalizer (noise-stripped & secret-redacted).

Companion for Burp Suite Community & Professional users: diffs two raw HTTP response captures
(`--baseline` vs `--modified`), ignoring volatile headers (`Date`, `ETag`, `X-Request-Id`,
`CF-Ray`, `Age`, `Content-Length`, `Set-Cookie` values redacted!), comparing status code,
security/CORS/cache header changes, JSON key additions/removals, and normalized body similarity!

Usage example:
    python3 scripts/13_web_api_elite/burp_repeater_diff_normalizer.py \
        --baseline resp1.txt --modified resp2.txt --format json

Limitations & false-positive notes:
- Strictly offline text comparison; never prints raw cookie/token/body secrets.
"""

from __future__ import annotations

import argparse
import difflib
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

TOOL_NAME = "burp_repeater_diff_normalizer"
TOOL_VERSION = "0.1.0"
VOLATILE_HDRS = {"date", "etag", "age", "x-request-id", "x-trace-id", "cf-ray", "x-amzn-requestid", "content-length", "server-timing", "last-modified"}
REDACT_HDRS = {"set-cookie", "authorization", "cookie", "x-csrf-token"}


def _parse_resp(raw: str) -> dict[str, Any]:
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    lines = parts[0].splitlines()
    body = parts[1] if len(parts) > 1 else ""
    status = 0
    if lines:
        toks = lines[0].split()
        if len(toks) >= 2 and toks[1].isdigit():
            status = int(toks[1])
    hdrs: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            kl = k.strip().lower()
            if kl in VOLATILE_HDRS:
                continue
            hdrs[kl] = "<REDACTED>" if kl in REDACT_HDRS else v.strip()
    json_keys: set[str] = set()
    if body.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                json_keys = {str(k) for k in obj.keys()}
        except json.JSONDecodeError:
            pass
    return {"status": status, "headers": hdrs, "body_len": len(body), "body_preview_redacted": len(body), "body_raw": body, "json_keys": json_keys}


def diff_responses(base_raw: str, mod_raw: str, target: str) -> ToolReport:
    started = utc_now_iso()
    b = _parse_resp(base_raw)
    m = _parse_resp(mod_raw)
    findings: list[Finding] = []

    hdr_added = sorted(set(m["headers"]) - set(b["headers"]))
    hdr_removed = sorted(set(b["headers"]) - set(m["headers"]))
    hdr_changed = sorted(k for k in set(b["headers"]) & set(m["headers"]) if b["headers"][k] != m["headers"][k])
    ratio = round(difflib.SequenceMatcher(None, b["body_raw"][:20_000], m["body_raw"][:20_000]).ratio(), 3)
    keys_added = sorted(m["json_keys"] - b["json_keys"])
    keys_removed = sorted(b["json_keys"] - m["json_keys"])

    if b["status"] != m["status"]:
        findings.append(Finding("DIFF-STATUS-CHANGED", f"HTTP status changed: {b['status']} -> {m['status']}", "info", "verified", target, "Behavior change observed between baseline and modified capture.", "Review whether status transition reflects proper validation/authz.", "CWE-200", "high", evidence={"baseline_status": b["status"], "modified_status": m["status"]}))
    if keys_added:
        findings.append(Finding("DIFF-JSON-KEYS-ADDED", f"New JSON top-level key(s) appeared: {keys_added[:10]}", "medium", "verified", target, "Unexpected extra fields in modified response may indicate error/data leakage (values redacted).", "Confirm no internal or unauthorized attributes were disclosed.", "CWE-200", "high", evidence={"added_keys": keys_added[:20]}))
    if "access-control-allow-origin" in hdr_added or "access-control-allow-origin" in hdr_changed:
        findings.append(Finding("DIFF-CORS-HEADER-CHANGED", "Access-Control-Allow-Origin changed between captures", "medium", "verified", target, "Dynamic ACAO changes warrant strict origin allowlist verification.", "Confirm server validates Origin strictly against allowlist.", "CWE-942", "high"))
    if ratio < 0.7 and b["status"] == m["status"]:
        findings.append(Finding("DIFF-SIGNIFICANT-BODY-DELTA", f"Substantial body delta ({ratio} similarity) at same HTTP {m['status']}", "info", "verified", target, f"Body bytes changed {b['body_len']} -> {m['body_len']} (raw body redacted).", "Inspect normalized captures locally inside Burp Comparer.", "CWE-200", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-burp-diff",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "baseline_status": b["status"],
            "modified_status": m["status"],
            "body_length_delta": m["body_len"] - b["body_len"],
            "body_similarity": ratio,
            "headers_added": hdr_added,
            "headers_removed": hdr_removed,
            "headers_changed": hdr_changed,
            "json_keys_added": keys_added,
            "json_keys_removed": keys_removed,
            "secrets_redacted": True,
        },
        limitations=["Never echoes raw HTTP body contents or sensitive header values."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff two raw Burp Repeater HTTP responses offline (redacted).")
    parser.add_argument("--baseline", required=True, help="Baseline raw HTTP response file.")
    parser.add_argument("--modified", required=True, help="Modified raw HTTP response file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bp, mp = Path(args.baseline), Path(args.modified)
    if not bp.is_file() or not mp.is_file():
        logger.error("Both --baseline and --modified must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = diff_responses(bp.read_text(encoding="utf-8", errors="ignore"), mp.read_text(encoding="utf-8", errors="ignore"), f"{bp.name} vs {mp.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
