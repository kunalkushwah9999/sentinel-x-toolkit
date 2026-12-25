#!/usr/bin/env python3
"""Offline raw HTTP request framing/smuggling-anomaly linter (CWE-444; zero live sending!).

Inspects saved raw HTTP request captures (for defensive proxy/WAF/parser debugging):
- Co-occurring `Transfer-Encoding` and `Content-Length` headers (CL.TE / TE.CL risk!)
- Duplicate `Content-Length` headers (especially mismatched lengths!)
- Obfuscated `Transfer-Encoding` values (whitespace/tabs/non-`chunked` or duplicate TE headers)
- Duplicate `Host` headers
- Header lines containing bare `LF` instead of `CRLF` (RFC 9112 violation)

Usage example:
    python3 scripts/13_web_api_elite/burp_request_smuggling_header_lint.py --input raw_req.txt --format json

Limitations & false-positive notes:
- Offline syntax lint only; never emits raw header values/cookies or sends requests.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "burp_request_smuggling_header_lint"
TOOL_VERSION = "0.1.0"


def lint_raw_request(raw: bytes, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head_bytes = raw.split(sep, 1)[0]
    if b"\n" in head_bytes.replace(b"\r\n", b""):
        findings.append(Finding("HTTP-FRAMING-BARE-LF", "Header block contains bare LF without CR (RFC 9112 framing anomaly)", "low", "verified", target, "Lenient parsers accepting bare LF alongside strict proxies can desync.", "Normalize and reject bare LF line endings at front-end proxy.", "CWE-444", "high"))

    text = head_bytes.decode("latin-1", errors="ignore")
    lines = text.splitlines()
    cl_vals: list[str] = []
    te_vals: list[str] = []
    host_count = 0
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        name, val = ln.split(":", 1)
        nl = name.strip().lower()
        if nl == "content-length":
            cl_vals.append(val.strip())
        elif nl == "transfer-encoding" or "transfer-encoding" in nl:
            te_vals.append(val)
            if name != name.strip() or "\t" in val or val.strip().lower() != "chunked":
                findings.append(Finding("HTTP-FRAMING-OBFUSCATED-TE", "Non-canonical or obfuscated Transfer-Encoding header", "high", "verified", target, "Whitespace/tab/non-standard TE headers exploit parser discrepancies (CWE-444).", "Reject non-canonical `Transfer-Encoding` headers with HTTP 400.", "CWE-444", "high"))
        elif nl == "host":
            host_count += 1

    if cl_vals and te_vals:
        findings.append(Finding("HTTP-FRAMING-CL-AND-TE", "Both Content-Length and Transfer-Encoding present", "high", "verified", target, "Co-occurring CL and TE headers cause CL.TE/TE.CL desynchronization across proxy chains.", "Reject requests containing both CL and TE per RFC 9112 (HTTP 400).", "CWE-444", "high"))
    if len(cl_vals) > 1:
        sev = "high" if len(set(cl_vals)) > 1 else "medium"
        findings.append(Finding("HTTP-FRAMING-DUP-CL", f"Duplicate Content-Length headers ({len(cl_vals)} seen; values mismatch={len(set(cl_vals)) > 1})", sev, "verified", target, "Multiple Content-Length headers create ambiguous body lengths.", "Reject duplicate Content-Length headers with HTTP 400.", "CWE-444", "high"))
    if host_count > 1:
        findings.append(Finding("HTTP-FRAMING-DUP-HOST", f"Duplicate Host headers ({host_count} seen)", "medium", "verified", target, "Multiple Host headers risk cache poisoning and virtual-host routing confusion.", "Reject requests with more than one `Host` header (HTTP 400).", "CWE-644", "high"))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-http-lint", target, started, utc_now_iso(), findings, {"cl_count": len(cl_vals), "te_count": len(te_vals), "host_count": host_count}, ["Offline framing syntax check only; never emits cookies/auth headers or sends HTTP traffic."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint raw HTTP request captures for RFC 9112 smuggling/framing anomalies.")
    parser.add_argument("--input", required=True, help="Raw HTTP request file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = lint_raw_request(path.read_bytes(), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
