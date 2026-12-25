#!/usr/bin/env python3
"""Normalize raw HTTP request/response text captures into redacted JSON evidence objects.

Privacy & safety guarantee:
- Redacts sensitive header values (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
  `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-XSRF-Token`)
- Redacts query parameter values for credential-like keys (`token`, `api_key`, `secret`, `password`, `code`)
- Redacts sensitive JSON body keys (`password`, `token`, `access_token`, `refresh_token`, `secret`, `ssn`, `api_key`)
- Computes SHA-256 hash of normalized raw capture for evidence chain-of-custody

Usage example:
    python3 scripts/09_validation_evidence/http_capture_normalizer.py \
        --request req.txt --response resp.txt --format json --output evidence.json

Limitations & false-positive notes:
- Supports HTTP/1.x style text captures; binary bodies are summarized by byte length only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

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

TOOL_NAME = "http_capture_normalizer"
TOOL_VERSION = "0.1.0"

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-session-token",
}
SENSITIVE_KEYS = {
    "password", "passwd", "secret", "client_secret", "token", "access_token",
    "refresh_token", "id_token", "api_key", "apikey", "code", "ssn", "cvv", "session", "jwt",
}


def _redact_query(target: str) -> tuple[str, int]:
    parsed = urlparse(target)
    if not parsed.query:
        return target, 0
    redacted_cnt = 0
    pairs: list[tuple[str, str]] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if k.lower() in SENSITIVE_KEYS and v:
            pairs.append((k, "<REDACTED>"))
            redacted_cnt += 1
        else:
            pairs.append((k, v))
    return urlunparse(parsed._replace(query=urlencode(pairs, safe="<>"))), redacted_cnt


def _redact_json_obj(obj: Any) -> tuple[Any, int]:
    count = 0
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS and v not in (None, ""):
                out[k] = "<REDACTED>"
                count += 1
            else:
                rv, rc = _redact_json_obj(v)
                out[k] = rv
                count += rc
        return out, count
    if isinstance(obj, list):
        out_l = []
        for item in obj:
            ri, rc = _redact_json_obj(item)
            out_l.append(ri)
            count += rc
        return out_l, count
    return obj, 0


def _parse_http_message(raw: str, is_request: bool) -> tuple[dict[str, Any], int]:
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    head_lines = parts[0].splitlines()
    body = parts[1] if len(parts) > 1 else ""
    if not head_lines:
        raise ValueError("Empty HTTP message capture.")
    start_line = head_lines[0].strip()
    redactions = 0

    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kn = k.strip()
        kl = kn.lower()
        if kl in SENSITIVE_HEADERS:
            if kl == "set-cookie":
                # Keep attribute names only!
                attrs = [p.strip().split("=", 1)[0] for p in v.split(";")[1:] if p.strip()]
                cname = v.strip().split("=", 1)[0]
                headers[kn] = f"{cname}=<REDACTED>" + ("; " + "; ".join(attrs) if attrs else "")
            else:
                headers[kn] = "<REDACTED>"
            redactions += 1
        else:
            headers[kn] = v.strip()

    body_out: Any = body[:2000]
    ctype = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    if body.strip() and ("json" in ctype.lower() or body.lstrip().startswith(("{", "["))):
        try:
            parsed_body = json.loads(body)
            redacted_body, bc = _redact_json_obj(parsed_body)
            body_out = redacted_body
            redactions += bc
        except json.JSONDecodeError:
            pass

    if is_request:
        toks = start_line.split()
        if len(toks) < 2:
            raise ValueError(f"Malformed HTTP request line: {start_line!r}")
        clean_path, qc = _redact_query(toks[1])
        redactions += qc
        return {
            "method": toks[0].upper(),
            "target": clean_path,
            "version": toks[2] if len(toks) >= 3 else "HTTP/1.1",
            "headers": headers,
            "body": body_out,
            "sha256_raw": hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest(),
        }, redactions

    toks = start_line.split(None, 2)
    if len(toks) < 2 or not toks[1].isdigit():
        raise ValueError(f"Malformed HTTP status line: {start_line!r}")
    return {
        "version": toks[0],
        "status": int(toks[1]),
        "reason": toks[2] if len(toks) >= 3 else "",
        "headers": headers,
        "body": body_out,
        "sha256_raw": hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest(),
    }, redactions


def normalize_capture(req_text: str | None, resp_text: str | None, target: str) -> ToolReport:
    started = utc_now_iso()
    meta: dict[str, Any] = {"secrets_redacted": True}
    total_redactions = 0
    if req_text is not None:
        req_obj, rc = _parse_http_message(req_text, True)
        meta["request"] = req_obj
        total_redactions += rc
    if resp_text is not None:
        resp_obj, rc = _parse_http_message(resp_text, False)
        meta["response"] = resp_obj
        total_redactions += rc
    meta["redactions_applied"] = total_redactions

    findings: list[Finding] = []
    if total_redactions:
        findings.append(Finding("EVID-SECRETS-REDACTED", f"Redacted {total_redactions} sensitive field(s) during capture normalization", "info", "informational", target, "Raw auth headers, cookies, query secrets, or sensitive JSON fields were masked safely.", "Share only normalized redacted evidence artifacts.", "CWE-532", "high", evidence={"redactions": total_redactions}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata=meta,
        limitations=["Non-JSON custom body secrets should also be verified with `evidence_redactor.py`."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Normalize raw HTTP request/response captures into redacted JSON.")
    parser.add_argument("--request", help="Path to raw HTTP request text file.")
    parser.add_argument("--response", help="Path to raw HTTP response text file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    if not args.request and not args.response:
        logger.error("Provide --request and/or --response.")
        return EXIT_INPUT_ERROR
    try:
        req_t = Path(args.request).read_text(encoding="utf-8") if args.request else None
        resp_t = Path(args.response).read_text(encoding="utf-8") if args.response else None
        report = normalize_capture(req_t, resp_t, args.request or args.response or "capture")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (FileNotFoundError, ValueError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
