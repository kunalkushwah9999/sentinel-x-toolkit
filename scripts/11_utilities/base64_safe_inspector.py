#!/usr/bin/env python3
"""Safely decode and classify Base64 / Base64url blobs with strict size limits offline.

Privacy & safety guarantee:
- Refuses inputs exceeding `--max-bytes` (prevents memory exhaustion).
- Classifies decoded content (`json`, `jwt_part`, `xml_text`, `utf8_text`, `png`, `pdf`, `zip`,
  `gzip`, `der_asn1`, `binary`) and flags sensitive keywords WITHOUT echoing raw secrets!

Usage example:
    python3 scripts/11_utilities/base64_safe_inspector.py --input blob.txt --format json

Limitations & false-positive notes:
- Single-layer bounded inspection only; never executes or extracts decoded payloads.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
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

TOOL_NAME = "base64_safe_inspector"
TOOL_VERSION = "0.1.0"
SENSITIVE_RE = re.compile(r"(password|secret|private key|api_key|access_token|refresh_token)", re.I)


def _classify_bytes(raw: bytes) -> str:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"%PDF-"):
        return "pdf"
    if raw.startswith(b"PK\x03\x04"):
        return "zip"
    if raw.startswith(b"\x1f\x8b"):
        return "gzip"
    if raw.startswith(b"\x30\x82") or raw.startswith(b"\x30\x81"):
        return "der_asn1"
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "binary"
    st = txt.lstrip()
    if st.startswith(("{", "[")):
        try:
            obj = json.loads(st)
            if isinstance(obj, dict) and ({"alg", "typ"} <= set(obj.keys()) or {"sub", "exp", "iat"} & set(obj.keys())):
                return "jwt_json_object"
            return "json"
        except json.JSONDecodeError:
            pass
    if st.startswith("<"):
        return "xml_or_html"
    return "utf8_text"


def inspect_blob(text: str, max_bytes: int, target: str) -> ToolReport:
    started = utc_now_iso()
    cleaned = "".join(text.split())
    if not cleaned:
        raise ValueError("Empty input.")
    if len(cleaned) > max_bytes * 2:
        raise ValueError(f"Encoded input exceeds limit ({len(cleaned)} chars).")

    is_urlsafe = ("-" in cleaned or "_" in cleaned or (len(cleaned) % 4 != 0 and "=" not in cleaned))
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded) if is_urlsafe else base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid Base64/Base64url input: {exc}") from exc

    if len(decoded) > max_bytes:
        raise ValueError(f"Decoded payload ({len(decoded)} bytes) exceeds --max-bytes ({max_bytes}).")

    kind = _classify_bytes(decoded)
    findings: list[Finding] = []
    has_sensitive_hint = False
    if kind in {"json", "jwt_json_object", "xml_or_html", "utf8_text"}:
        txt = decoded.decode("utf-8", errors="ignore")
        if SENSITIVE_RE.search(txt):
            has_sensitive_hint = True
            findings.append(Finding("B64-SENSITIVE-HINT", "Decoded content references sensitive/credential keywords (redacted)", "medium", "potential", target, "Encoding is not encryption; sensitive fields inside Base64 blobs are trivially readable.", "Do not store secrets or tokens in Base64; use proper encryption/redaction.", "CWE-312", "medium", evidence={"content_type": kind, "value_redacted": True}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "encoding": "base64url" if is_urlsafe else "base64",
            "decoded_bytes": len(decoded),
            "classification": kind,
            "sha256_decoded": hashlib.sha256(decoded).hexdigest(),
            "sensitive_keyword_hint": has_sensitive_hint,
            "raw_payload_redacted": True,
        },
        limitations=["Never outputs raw decoded payload to avoid leaking embedded secrets."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely decode and classify Base64/Base64url blobs offline.")
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--input", help="File containing Base64/Base64url text.")
    grp.add_argument("--text", help="Base64/Base64url string.")
    parser.add_argument("--max-bytes", type=int, default=65536)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    try:
        if args.input:
            p = Path(args.input)
            if not p.is_file():
                logger.error("Input file not found: %s", p)
                return EXIT_INPUT_ERROR
            raw = p.read_text(encoding="utf-8")
            target = str(p)
        else:
            raw = args.text
            target = "cli-text"
        report = inspect_blob(raw, args.max_bytes, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
