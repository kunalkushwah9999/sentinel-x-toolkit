#!/usr/bin/env python3
"""Audit CDN/proxy configs and HAR captures for Web Cache Deception & Cache Poisoning risks.

Checks:
- Nginx/Varnish/Apache rules matching static extensions (`\\.(css|js|png|jpg|ico|svg)$`) while
  stripping `Cache-Control` or forcing `proxy_cache` without checking backend `Content-Type`
  or `Set-Cookie` / `Authorization` (PortSwigger Web Cache Deception!)
- Proxy configs forwarding unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-Scheme`) directly to backends
- HAR/JSON captures where authenticated endpoints (`/account`, `/profile`, `/api/`, `/settings`,
  or requests carrying `Authorization`/`Cookie`) return cacheable headers (`public`, `s-maxage`,
  or `X-Cache: HIT`!) without `private, no-store`!

Usage example:
    python3 scripts/13_web_api_elite/cache_deception_config_auditor.py --input nginx.conf --format json
    python3 scripts/13_web_api_elite/cache_deception_config_auditor.py --input traffic.har --format json

Limitations & false-positive notes:
- Offline review of proxy configs or HAR captures only; never sends cache-poisoning probes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "cache_deception_config_auditor"
TOOL_VERSION = "0.1.0"

STATIC_EXT_LOC_RE = re.compile(r"location\s+~?\*?\s+.*(?:\.css|\.js|css\|js|png\|jpg|ico|svg)", re.I)
PROXY_PASS_OR_CACHE_RE = re.compile(r"\b(?:proxy_cache|proxy_ignore_headers\s+.*Cache-Control|proxy_ignore_headers\s+.*Set-Cookie)\b", re.I)
UNKEYED_HDR_RE = re.compile(r"\b(?:proxy_set_header|RequestHeader\s+set)\s+(X-Forwarded-Host|X-Original-URL|X-Rewrite-URL|X-Forwarded-Scheme)\b", re.I)
SENSITIVE_PATH_RE = re.compile(r"/(account|profile|me|settings|billing|orders?|invoices?|api/|admin|dashboard|wallet|tokens?)", re.I)


def audit_proxy_config(text: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for idx, raw in enumerate(lines):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        loc = f"{target}:{idx + 1}"

        if STATIC_EXT_LOC_RE.search(line):
            blk = "\n".join(lines[idx:min(len(lines), idx + 15)])
            if PROXY_PASS_OR_CACHE_RE.search(blk) and not re.search(r"proxy_cache_bypass\s+.*\$http_authorization|\$http_cookie", blk, re.I):
                findings.append(
                    Finding(
                        rule_id="CACHE-WCD-EXTENSION-RULE",
                        title="Static-extension location enables caching without auth bypass guard",
                        severity="high",
                        status="potential",
                        target=loc,
                        description="Caching purely by URL extension (`.css`/`.js`/`.png`) risks Web Cache Deception if the origin ignores path suffixes on dynamic routes.",
                        remediation="Bypass cache on Authorization/Cookie headers, reject unexpected path suffixes on dynamic routes, and key/honor origin `Cache-Control: private, no-store`.",
                        cwe="CWE-525",
                        confidence="medium",
                    )
                )

        if re.search(r"proxy_ignore_headers\s+[^\n;]*(?:Cache-Control|Set-Cookie|Vary)", line, re.I):
            findings.append(Finding("CACHE-IGNORE-ORIGIN-HEADERS", "Proxy ignores origin Cache-Control / Set-Cookie / Vary headers", "high", "verified", loc, "Overriding origin cache directives can cause private authenticated responses to be cached publicly.", "Honor origin `Cache-Control`, `Set-Cookie`, and `Vary` headers for dynamic paths.", "CWE-525", "high"))

        mu = UNKEYED_HDR_RE.search(line)
        if mu:
            findings.append(Finding("CACHE-UNKEYED-HEADER-FWD", f"Proxy forwards potentially unkeyed header '{mu.group(1)}'", "medium", "potential", loc, "Unkeyed rewrite/host headers forwarded to origin apps are common Web Cache Poisoning vectors.", "Strip untrusted client values of X-Forwarded-Host / X-Original-URL / X-Rewrite-URL at the edge proxy.", "CWE-644", "medium", evidence={"header": mu.group(1)}))

        if re.search(r"merge_slashes\s+off\s*;", line, re.I):
            findings.append(Finding("CACHE-PATH-NORM-MISMATCH", "Nginx merge_slashes disabled (path-normalization divergence risk)", "low", "potential", loc, "Disabling slash normalization can create cache-vs-origin path mismatches.", "Keep `merge_slashes on;` unless strictly required and aligned with CDN/origin rules.", "CWE-525", "medium"))
    return findings


def audit_har(har: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    entries = (har.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR must contain 'log.entries'.")
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url", ""))
        path = urlparse(url).path or "/"
        clean_ep = f"{urlparse(url).hostname or ''}{path}"
        req_h = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (req.get("headers") or []) if isinstance(h, dict)}
        res_h = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (resp.get("headers") or []) if isinstance(h, dict)}
        is_auth = ("authorization" in req_h or "cookie" in req_h or bool(SENSITIVE_PATH_RE.search(path)))
        if not is_auth:
            continue
        cc = res_h.get("cache-control", "").lower()
        xcache = res_h.get("x-cache", "").lower()
        cf_cache = res_h.get("cf-cache-status", "").lower()
        if "hit" in xcache or cf_cache == "hit":
            findings.append(Finding("CACHE-WCD-AUTH-HIT", f"Cache HIT observed on authenticated/sensitive path: {clean_ep}", "high", "potential", clean_ep, "A shared cache served a HIT for an authenticated/sensitive request (verify response contains no user-specific data!).", "Set `Cache-Control: private, no-store` and exclude dynamic/API paths from CDN caching.", "CWE-525", "high", evidence={"x_cache": xcache or None, "cf_cache_status": cf_cache or None}))
        elif "public" in cc or "s-maxage" in cc:
            findings.append(Finding("CACHE-WCD-PUBLIC-HEADER", f"Authenticated/sensitive response sets public/s-maxage Cache-Control: {clean_ep}", "high", "verified", clean_ep, "Permitting shared caching on authenticated routes risks cross-user data leakage.", "Return `Cache-Control: private, no-store` on user-specific responses.", "CWE-525", "high", evidence={"cache_control": cc}))
        elif "no-store" not in cc and "private" not in cc and "set-cookie" in res_h:
            findings.append(Finding("CACHE-NO-PRIVATE-ON-SETCOOKIE", f"Response sets cookie without private/no-store Cache-Control: {clean_ep}", "medium", "verified", clean_ep, "Caches may store responses containing Set-Cookie headers if origin omits cache restrictions.", "Add `Cache-Control: private, no-store`.", "CWE-525", "high"))
    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit proxy configs or HAR files for Web Cache Deception/Poisoning risks.")
    parser.add_argument("--input", required=True, help="HAR file or Nginx/Apache/proxy config file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    started = utc_now_iso()
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
        if path.suffix.lower() in {".har", ".json"}:
            findings = audit_har(json.loads(text), str(path))
            mode = "offline-har"
        else:
            findings = audit_proxy_config(text, str(path))
            mode = "offline-config"
        report = ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode=mode, target=str(path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"secrets_redacted": True}, limitations=["Offline config/capture review only; zero cache-poisoning probes sent."])
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
