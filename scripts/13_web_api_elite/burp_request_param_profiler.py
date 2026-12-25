#!/usr/bin/env python3
"""Deep parameter & body profiler for Burp Suite XML exports or raw HTTP request files.

Extracts parameter names from URL query strings, `application/x-www-form-urlencoded`,
JSON bodies (recursive key paths), and XML tags (`defusedxml`), classifying high-value
security review targets:
`object_id`, `tenant_or_role`, `business_logic_money`, `ssrf_url`, `redirect_url`,
`file_path`, `template_or_query`, `auth_credential` — **NEVER outputs raw parameter values**!

Usage example:
    python3 scripts/13_web_api_elite/burp_request_param_profiler.py --input request.txt --format json

Limitations & false-positive notes:
- Parameter classification prioritizes manual authorized review; does not indicate confirmed bugs.
"""

from __future__ import annotations

import argparse
import base64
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

TOOL_NAME = "burp_request_param_profiler"
TOOL_VERSION = "0.1.0"

PARAM_CLASSES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("business_logic_money", re.compile(r"(price|cost|amount|total|subtotal|discount|coupon|promo|credit|balance|refund|qty|quantity|plan|tier|currency)", re.I)),
    ("tenant_or_role", re.compile(r"(role|is_?admin|admin|perm|privilege|scope|tenant|org_?id|company_?id|workspace_?id|owner_?id|verified|status|approved)", re.I)),
    ("object_id", re.compile(r"(?:^|_|\.)(?:id|uid|user_?id|account_?id|order_?id|invoice_?id|doc_?id|file_?id|item_?id)$|Id$", re.I)),
    ("ssrf_url", re.compile(r"(url|uri|webhook|callback|endpoint|proxy|fetch|feed|host|domain|src)$", re.I)),
    ("redirect_url", re.compile(r"^(?:next|redirect|redirect_?uri|redirect_?url|return|return_?to|goto|dest|continue)$", re.I)),
    ("file_path", re.compile(r"(file|filename|filepath|path|template|include|doc|download|dir|folder)$", re.I)),
    ("template_or_query", re.compile(r"(query|filter|search|sort|order_?by|where|expr|tpl|template|format|cmd|exec|xpath|ldap)", re.I)),
    ("auth_credential", re.compile(r"(password|passwd|secret|token|api_?key|jwt|session|sid|otp|code|auth)", re.I)),
)


def _classify(name: str) -> list[str]:
    leaf = name.rsplit(".", 1)[-1].replace("[]", "")
    return [cls for cls, pat in PARAM_CLASSES if pat.search(leaf)]


def _walk_json_keys(obj: Any, prefix: str, out: set[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            out.add(full)
            _walk_json_keys(v, full, out, depth + 1)
    elif isinstance(obj, list) and obj:
        _walk_json_keys(obj[0], f"{prefix}[]", out, depth + 1)


def _extract_from_raw_req(raw: str) -> tuple[str, list[tuple[str, str]]]:
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    head_lines = parts[0].splitlines()
    body = parts[1] if len(parts) > 1 else ""
    if not head_lines:
        return "unknown", []
    toks = head_lines[0].split()
    method = toks[0].upper() if toks else "GET"
    target = toks[1] if len(toks) >= 2 else "/"
    ctype = ""
    for ln in head_lines[1:]:
        if ln.lower().startswith("content-type:"):
            ctype = ln.split(":", 1)[1].strip().lower()
            break
    ep = f"{method} {urlparse(target).path or '/'}"
    found: list[tuple[str, str]] = []
    for k, _ in parse_qsl(urlparse(target).query, keep_blank_values=True):
        found.append(("query", k))
    if body.strip():
        if "json" in ctype or body.lstrip().startswith(("{", "[")):
            try:
                jkeys: set[str] = set()
                _walk_json_keys(json.loads(body), "", jkeys)
                for jk in sorted(jkeys):
                    found.append(("json", jk))
            except json.JSONDecodeError:
                pass
        elif "x-www-form-urlencoded" in ctype or ("=" in body and "<" not in body[:10]):
            for k, _ in parse_qsl(body.strip(), keep_blank_values=True):
                found.append(("form", k))
        elif "xml" in ctype or body.lstrip().startswith("<"):
            try:
                from defusedxml import ElementTree as SafeET

                root = SafeET.fromstring(body)
                for elem in root.iter():
                    tag = elem.tag.rsplit("}", 1)[-1]
                    found.append(("xml", tag))
            except Exception:
                pass
    return ep, found


def profile_input(path: Path) -> ToolReport:
    started = utc_now_iso()
    raw_requests: list[str] = []
    if path.suffix.lower() == ".xml":
        from defusedxml import ElementTree as SafeET

        root = SafeET.parse(str(path)).getroot()
        for item in root.findall("item"):
            rn = item.find("request")
            if rn is None or not (rn.text or ""):
                continue
            txt = rn.text
            if rn.attrib.get("base64", "false").lower() == "true":
                txt = base64.b64decode("".join(txt.split())).decode("latin-1", errors="ignore")
            raw_requests.append(txt)
    else:
        raw_requests.append(path.read_text(encoding="utf-8", errors="ignore"))

    inventory: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    for raw in raw_requests:
        ep, params = _extract_from_raw_req(raw)
        for loc, name in params:
            cats = _classify(name)
            key = f"{loc}:{name}"
            entry = inventory.setdefault(key, {"location": loc, "name": name, "categories": cats, "count": 0, "endpoints": set()})
            entry["count"] += 1
            if len(entry["endpoints"]) < 5:
                entry["endpoints"].add(ep)

    out_list = []
    for key in sorted(inventory):
        e = inventory[key]
        out_list.append({**e, "endpoints": sorted(e["endpoints"])})
        cats = e["categories"]
        if "business_logic_money" in cats and e["location"] != "query":
            findings.append(Finding("PARAM-PROF-MONEY-FIELD", f"Client request supplies business-logic/money field '{e['name']}'", "medium", "potential", key, "Verify server recomputes prices, totals, discounts, and plans strictly from authoritative database state (WSTG-BUSL-03).", "Ignore client-supplied pricing/discount totals on the server.", "CWE-602", "medium", evidence={"endpoints": sorted(e["endpoints"])}))
        elif "tenant_or_role" in cats:
            findings.append(Finding("PARAM-PROF-PRIV-TENANT-FIELD", f"Request supplies privilege/tenant/status field '{e['name']}'", "medium", "potential", key, "Verify field cannot be overwritten via mass assignment or spoofed across tenants (API3/API5:2023).", "Derive role/tenant strictly from verified server session/JWT and allowlist writable DTO fields.", "CWE-915", "medium", evidence={"endpoints": sorted(e["endpoints"])}))
        elif "auth_credential" in cats and e["location"] == "query":
            findings.append(Finding("PARAM-PROF-CRED-IN-QUERY", f"Credential-like parameter '{e['name']}' sent in query string", "medium", "potential", key, "Query secrets leak via proxy logs, history, and Referer headers (values stripped).", "Move credentials to headers or POST body.", "CWE-598", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-burp-profiler",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"requests_profiled": len(raw_requests), "unique_parameters": len(out_list), "parameters": out_list, "values_redacted": True},
        limitations=["Profiles names/locations only; raw values are deliberately discarded."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Profile Burp XML or raw HTTP request parameters offline (redacted).")
    parser.add_argument("--input", required=True, help="Burp XML export or raw HTTP request text file.")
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
        report = profile_input(path)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Profiling failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
