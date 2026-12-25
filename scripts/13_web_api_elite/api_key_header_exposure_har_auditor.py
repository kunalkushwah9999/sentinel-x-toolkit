#!/usr/bin/env python3
"""Offline HAR / Burp XML auditor for API key & token transport hygiene (strictly redacted).

Checks where credentials travel inside captured traffic without ever printing raw values:
- API keys / bearer tokens passed inside URL query strings (`?api_key=`, `?token=`, `?key=`, `?access_token=`)
- Credentials transmitted over plaintext `http://`
- Same credential hash reused across multiple distinct hosts (cross-origin token leakage risk!)
- Authenticated responses omitting `Cache-Control: no-store` / `private`

Usage example:
    python3 scripts/13_web_api_elite/api_key_header_exposure_har_auditor.py --input session.har --format json

Limitations & false-positive notes:
- All values are SHA-256 prefix-hashed in memory and never emitted; query parameter names alone
  are reported for remediation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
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

TOOL_NAME = "api_key_header_exposure_har_auditor"
TOOL_VERSION = "0.1.0"
KEY_QUERY_NAMES = {"api_key", "apikey", "key", "token", "access_token", "auth_token", "secret", "client_secret", "jwt"}
KEY_HDR_NAMES = {"authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token"}


def _fp(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8", errors="ignore")).hexdigest()[:10]


def audit_har(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (data.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR JSON: missing log.entries list.")

    findings: list[Finding] = []
    token_hosts: dict[str, set[str]] = defaultdict(set)
    seen_q: set[tuple[str, str]] = set()
    seen_http: set[str] = set()
    seen_cache: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        is_http = parsed.scheme.lower() == "http"

        for k, v in parse_qsl(parsed.query, keep_blank_values=False):
            kl = k.lower()
            if kl in KEY_QUERY_NAMES:
                token_hosts[_fp(v)].add(host)
                if (host, kl) not in seen_q:
                    seen_q.add((host, kl))
                    findings.append(Finding("CRED-QUERY-PARAM-TRANSPORT", f"Credential-like query param '?{kl}=' sent to {host}", "high", "verified", f"{host}{path}", "Credentials in URLs leak through logs, Referer headers, and browser history (value redacted).", "Move API keys/tokens to `Authorization` or dedicated request headers over HTTPS.", "CWE-598", "high", evidence={"param": kl, "value_redacted": True}))
                if is_http and host not in seen_http:
                    seen_http.add(host)
                    findings.append(Finding("CRED-PLAINTEXT-HTTP", f"Credential transmitted over plaintext HTTP to {host}", "critical", "verified", f"http://{host}{path}", "Cleartext HTTP exposes credentials to network observers (value redacted).", "Enforce HTTPS strictly and rotate any key sent over HTTP.", "CWE-319", "high"))

        has_auth_hdr = False
        for h in req.get("headers") or []:
            if not isinstance(h, dict):
                continue
            hn = str(h.get("name") or "").lower()
            hv = str(h.get("value") or "")
            if hn in KEY_HDR_NAMES and hv:
                has_auth_hdr = True
                token_hosts[_fp(hv)].add(host)
                if is_http and host not in seen_http:
                    seen_http.add(host)
                    findings.append(Finding("CRED-PLAINTEXT-HTTP", f"Auth header '{hn}' sent over plaintext HTTP to {host}", "critical", "verified", f"http://{host}{path}", "Cleartext HTTP exposes bearer/API credentials (value redacted).", "Enforce HTTPS strictly and rotate affected credentials.", "CWE-319", "high"))

        if has_auth_hdr and resp:
            cc = ""
            for rh in resp.get("headers") or []:
                if isinstance(rh, dict) and str(rh.get("name") or "").lower() == "cache-control":
                    cc = str(rh.get("value") or "").lower()
            if "no-store" not in cc and "private" not in cc and f"{host}{path}" not in seen_cache:
                seen_cache.add(f"{host}{path}")
                findings.append(Finding("CRED-RESP-MISSING-NO-STORE", f"Authenticated endpoint '{host}{path}' lacks Cache-Control no-store/private", "medium", "verified", f"{host}{path}", "Missing `no-store`/`private` risks caching sensitive authenticated responses.", "Set `Cache-Control: no-store` on authenticated API responses.", "CWE-525", "high"))

    for fp, hosts in sorted(token_hosts.items()):
        if len(hosts) > 1:
            findings.append(Finding("CRED-CROSS-HOST-REUSE", f"Same credential fingerprint '{fp}' sent to {len(hosts)} distinct hosts", "high", "verified", ", ".join(sorted(hosts)[:5]), "Reusing identical bearer/API tokens across multiple hosts expands blast radius if one host is third-party or compromised.", "Scope tokens strictly per audience/origin and never forward auth headers to third-party domains.", "CWE-522", "high", evidence={"host_count": len(hosts), "sha256_prefix": fp, "value_redacted": True}))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-har", target, started, utc_now_iso(), findings, {"entries_scanned": len(entries), "unique_credential_fps": len(token_hosts), "values_redacted": True}, ["Offline HAR analysis only; zero raw key/token values are printed."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HAR captures for API key/token transport hygiene (redacted).")
    parser.add_argument("--input", required=True, help="HAR JSON file path.")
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
        report = audit_har(json.loads(path.read_text(encoding="utf-8")), str(path))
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
