#!/usr/bin/env python3
"""Canonicalize URLs and flag deceptive/parser-confusion hygiene issues offline.

Performs RFC 3986-aware normalization:
- Lowercases scheme and hostname, strips default ports (`:80`, `:443`).
- Resolves `.` / `..` dot-segments via `posixpath.normpath`.
- Sorts query parameters deterministically and optionally strips tracking params.
- Flags parser-confusion and phishing/safety indicators: userinfo (`@`),
  backslashes (`\\`), CRLF/control chars, non-ASCII / punycode (`xn--`),
  double-encoded traversal (`%252e`), and plaintext `http://` schemes.

Usage example:
    python3 scripts/11_utilities/url_canonicalizer.py --input urls.txt --strip-tracking --format json

Limitations & false-positive notes:
- Canonicalization is lexical and does not follow server redirects or DNS.
- Query parameter sorting assumes the target application treats parameter order
  as insignificant (some signed URLs are order-sensitive).
"""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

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

TOOL_NAME = "url_canonicalizer"
TOOL_VERSION = "0.1.0"

TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "mc_cid", "mc_eid"}
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
DOUBLE_ENC_RE = re.compile(r"%25(?:2e|2f|5c|0d|0a)", re.IGNORECASE)


def canonicalize_url(raw: str, *, strip_tracking: bool = False) -> tuple[str, list[str]]:
    flags: list[str] = []
    if CONTROL_RE.search(raw):
        flags.append("control_chars")
    if "\\" in raw:
        flags.append("backslash_present")
    if DOUBLE_ENC_RE.search(raw):
        flags.append("double_encoded_meta")

    parsed = urlparse(raw.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"} or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid URL: {raw!r}")

    host = parsed.hostname.lower().rstrip(".")
    if any(ord(ch) > 127 for ch in host) or host.startswith("xn--") or ".xn--" in host:
        flags.append("idn_or_punycode")
    if parsed.username is not None or parsed.password is not None:
        flags.append("userinfo_present")
    if scheme in {"http", "ws"} and host not in {"localhost", "127.0.0.1", "::1"}:
        flags.append("plaintext_scheme")

    port = parsed.port
    default_port = 443 if scheme in {"https", "wss"} else 80
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = host_fmt if (port is None or port == default_port) else f"{host_fmt}:{port}"

    raw_path = parsed.path or "/"
    had_trailing_slash = raw_path.endswith("/") and raw_path != "/"
    norm_path = posixpath.normpath(raw_path)
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    if had_trailing_slash and not norm_path.endswith("/"):
        norm_path += "/"
    norm_path = quote(norm_path, safe="/:@!$&'()*+,;=-._~%")

    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if strip_tracking:
        pairs = [(k, v) for k, v in pairs if k.lower() not in TRACKING_PARAMS]
    pairs.sort()
    query = urlencode(pairs, doseq=True)

    canon = urlunparse((scheme, netloc, norm_path, "", query, ""))
    return canon, flags


def process_urls(raw_urls: list[str], target: str, *, strip_tracking: bool = False) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    duplicates = 0

    flag_meta = {
        "control_chars": ("high", "CWE-93", "URL contains ASCII control/CRLF characters."),
        "backslash_present": ("medium", "CWE-20", "URL contains backslashes which browsers and servers may normalize differently."),
        "double_encoded_meta": ("medium", "CWE-173", "URL contains double-encoded slash/dot/CRLF sequences."),
        "userinfo_present": ("high", "CWE-601", "URL contains userinfo (`user@host`) which can obscure the true destination host."),
        "idn_or_punycode": ("info", "CWE-451", "URL uses IDN/punycode hostname; review for homograph lookalikes."),
        "plaintext_scheme": ("low", "CWE-319", "Non-loopback URL uses unencrypted http/ws transport."),
    }

    for raw in raw_urls:
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        try:
            canon, flags = canonicalize_url(text, strip_tracking=strip_tracking)
        except ValueError:
            findings.append(
                Finding(
                    rule_id="URL-INVALID",
                    title="Invalid or unsupported URL entry",
                    severity="info",
                    status="verified",
                    target=text[:120],
                    description="Entry could not be parsed as HTTP(S)/WS(S) URL.",
                    remediation="Remove or correct the malformed URL.",
                    confidence="high",
                )
            )
            continue

        is_dup = canon in seen
        if is_dup:
            duplicates += 1
        seen.add(canon)
        entries.append({"raw": text, "canonical": canon, "flags": flags, "duplicate": is_dup})

        for fl in flags:
            sev, cwe, desc = flag_meta[fl]
            findings.append(
                Finding(
                    rule_id=f"URL-FLAG-{fl.upper()}",
                    title=f"URL hygiene alert ({fl})",
                    severity=sev,
                    status="verified",
                    target=canon,
                    description=desc,
                    remediation="Validate and normalize URLs strictly on the server against allowlists before routing or fetching.",
                    cwe=cwe,
                    confidence="high",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "unique_canonical_count": len(seen),
            "duplicates_detected": duplicates,
            "urls": entries,
        },
        limitations=[
            "Does not resolve DNS or follow HTTP redirects.",
            "Strips fragments and reorders query parameters (avoid on order-sensitive HMAC-signed URLs).",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Canonicalize URLs and flag parser-confusion hygiene risks offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", action="append", help="Inline URL to canonicalize (repeatable).")
    group.add_argument("--input", help="File with one URL per line.")
    parser.add_argument("--strip-tracking", action="store_true", help="Strip common analytics params (utm_*, fbclid, gclid).")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            urls = path.read_text(encoding="utf-8").splitlines()
            target = str(path)
        else:
            urls = args.url
            target = "inline-urls"
        report = process_urls(urls, target, strip_tracking=args.strip_tracking)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
