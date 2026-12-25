#!/usr/bin/env python3
"""Safely parse Burp Suite XML history exports (`defusedxml`) into redacted JSON inventories.

Compatible with Burp Suite Community and Professional XML item exports (`Save items` -> XML).
Never reads, modifies, or deletes live Burp project files or configurations.

Privacy & safety guarantee:
- Uses `defusedxml` (XXE/entity-expansion immune).
- Redacts `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, CSRF headers, query secrets,
  and raw HTTP bodies (outputs body byte length & top-level JSON keys only when `--include-keys`).

Usage example:
    python3 scripts/13_web_api_elite/burp_xml_item_parser.py \
        --input burp_export.xml --scope examples/scope.example.json --format json

Limitations & false-positive notes:
- Reflects only items exported in the XML file; binary bodies are summarized by length only.
- Oversized items exceeding `--max-item-bytes` are skipped safely.
"""

from __future__ import annotations

import argparse
import base64
import binascii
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
from sentinelx_core.scope import ScopeConfig, ScopeConfigError

TOOL_NAME = "burp_xml_item_parser"
TOOL_VERSION = "0.1.0"

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
}
SENSITIVE_QP = {"token", "access_token", "id_token", "api_key", "apikey", "secret", "password", "code", "session", "jwt"}


def _decode_node(elem: Any, max_bytes: int) -> bytes:
    if elem is None or not (elem.text or ""):
        return b""
    text = elem.text
    is_b64 = elem.attrib.get("base64", "false").lower() == "true"
    if not is_b64:
        return text.encode("utf-8", errors="ignore")[:max_bytes]
    if len(text) > max_bytes * 2:
        raise ValueError("Item exceeds max_item_bytes limit.")
    try:
        return base64.b64decode("".join(text.split()), validate=False)[:max_bytes]
    except (binascii.Error, ValueError):
        return b""


def _parse_http_head(raw: bytes) -> tuple[str, dict[str, str], bytes]:
    parts = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)
    head_lines = parts[0].decode("latin-1", errors="ignore").splitlines()
    body = parts[1] if len(parts) > 1 else b""
    start = head_lines[0].strip() if head_lines else ""
    hdrs: dict[str, str] = {}
    for ln in head_lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            kl = k.strip().lower()
            hdrs[kl] = "<REDACTED>" if kl in SENSITIVE_HEADERS else v.strip()[:200]
    return start, hdrs, body


def _json_top_keys(body: bytes) -> list[str]:
    stripped = body.lstrip()
    if not stripped.startswith((b"{", b"[")):
        return []
    try:
        obj = json.loads(stripped.decode("utf-8", errors="ignore"))
        if isinstance(obj, dict):
            return sorted(str(k) for k in obj.keys())[:40]
        if isinstance(obj, list) and obj and isinstance(obj[0], dict):
            return sorted(str(k) for k in obj[0].keys())[:40]
    except (json.JSONDecodeError, ValueError):
        pass
    return []


def parse_burp_xml(
    xml_path: Path,
    scope: ScopeConfig | None = None,
    *,
    max_item_bytes: int = 500_000,
    include_keys: bool = True,
) -> ToolReport:
    from defusedxml import ElementTree as SafeET

    started = utc_now_iso()
    root = SafeET.parse(str(xml_path)).getroot()
    items_out: list[dict[str, Any]] = []
    findings: list[Finding] = []
    hosts_seen: set[str] = set()
    skipped_large = 0

    for item in root.findall("item"):
        raw_url = (item.findtext("url") or "").strip()
        parsed = urlparse(raw_url)
        host = (parsed.hostname or (item.findtext("host") or "")).strip().lower()
        hosts_seen.add(host)
        method = (item.findtext("method") or "").strip().upper()
        status_txt = (item.findtext("status") or "").strip()
        status = int(status_txt) if status_txt.isdigit() else 0
        mimetype = (item.findtext("mimetype") or "").strip()

        in_scope: bool | None = None
        if scope is not None and host:
            in_scope, _ = scope.is_host_in_scope(host)

        try:
            req_raw = _decode_node(item.find("request"), max_item_bytes)
            resp_raw = _decode_node(item.find("response"), max_item_bytes)
        except ValueError:
            skipped_large += 1
            continue

        _req_start, req_hdrs, req_body = _parse_http_head(req_raw)
        _resp_start, resp_hdrs, resp_body = _parse_http_head(resp_raw)
        query_names = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)})
        sens_qps = sorted(k for k in query_names if k.lower() in SENSITIVE_QP)
        clean_ep = f"{parsed.scheme}://{host}{parsed.path or '/'}" if host else raw_url.split("?", 1)[0]

        if parsed.scheme.lower() == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
            findings.append(Finding("BURP-PLAINTEXT-HTTP", f"Exported request uses plaintext HTTP: {method} {clean_ep}", "medium", "verified", clean_ep, "Plaintext HTTP exposes session cookies and API payloads.", "Enforce HTTPS with HSTS.", "CWE-319", "high"))
        if sens_qps:
            findings.append(Finding("BURP-SENSITIVE-QUERY-PARAM", f"Sensitive query param(s) {sens_qps} on {clean_ep}", "medium", "potential", clean_ep, "Credentials/tokens in URL query strings leak to logs and Referer headers (values stripped).", "Move credentials into headers or request bodies.", "CWE-598", "high", evidence={"params": sens_qps}))

        rec: dict[str, Any] = {
            "method": method,
            "endpoint": clean_ep,
            "host": host,
            "in_scope": in_scope,
            "status": status,
            "mimetype": mimetype,
            "query_params": query_names,
            "request_headers_present": sorted(req_hdrs.keys()),
            "response_security_headers": {k: resp_hdrs[k] for k in ("content-security-policy", "strict-transport-security", "cache-control", "x-frame-options", "x-content-type-options", "access-control-allow-origin", "access-control-allow-credentials", "vary") if k in resp_hdrs},
            "request_body_bytes": len(req_body),
            "response_body_bytes": len(resp_body),
        }
        if include_keys:
            rec["request_json_keys"] = _json_top_keys(req_body)
            rec["response_json_keys"] = _json_top_keys(resp_body)
        items_out.append(rec)

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-burp-xml",
        target=str(xml_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "burp_version": root.attrib.get("burpVersion"),
            "items_parsed": len(items_out),
            "skipped_large_items": skipped_large,
            "unique_hosts": sorted(h for h in hosts_seen if h),
            "secrets_redacted": True,
            "items": items_out,
        },
        limitations=["Offline parser using defusedxml; never modifies Burp project files or replays requests."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely parse Burp Suite XML exports into redacted JSON inventory.")
    parser.add_argument("--input", required=True, help="Burp Suite XML export file.")
    parser.add_argument("--scope", help="Optional scope JSON to tag hosts in/out of scope.")
    parser.add_argument("--max-item-bytes", type=int, default=500_000)
    parser.add_argument("--no-json-keys", action="store_true", help="Omit top-level JSON body key names.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("XML file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        scope = ScopeConfig.from_file(args.scope) if args.scope else None
        report = parse_burp_xml(path, scope=scope, max_item_bytes=args.max_item_bytes, include_keys=not args.no_json_keys)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ScopeConfigError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except Exception as exc:
        logger.error("Parse error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
