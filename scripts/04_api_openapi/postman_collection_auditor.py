#!/usr/bin/env python3
"""Audit Postman Collection v2.1 JSON exports offline (redacting secrets!).

Recursively walks folders and requests to flag:
- Hardcoded bearer/basic/apikey tokens in `auth` or `header` objects (NOT `{{variables}}`!).
- Plaintext `http://` request URLs (non-loopback).
- Sensitive query params (`api_key`, `token`, `secret`, `password`) with literal values.
- `protocolProfileBehavior.strictSSL == false`.

Usage example:
    python3 scripts/04_api_openapi/postman_collection_auditor.py --input collection.json --format json

Limitations & false-positive notes:
- Always redacts literal tokens/passwords; never prints secret values.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "postman_collection_auditor"
TOOL_VERSION = "0.1.0"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
SENSITIVE_QP = {"token", "access_token", "api_key", "apikey", "secret", "password"}


def _is_var(val: str) -> bool:
    s = val.strip()
    return s.startswith("{{") and s.endswith("}}")


def _walk_items(items: list[Any], findings: list[Finding], stats: dict[str, int], prefix: str = "") -> None:
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "unnamed"))
        label = f"{prefix}/{name}" if prefix else name
        if isinstance(item.get("item"), list):
            _walk_items(item["item"], findings, stats, label)
            continue
        req = item.get("request")
        if not isinstance(req, dict):
            continue
        stats["requests"] += 1

        url_obj = req.get("url")
        raw_url = url_obj if isinstance(url_obj, str) else str((url_obj or {}).get("raw", ""))
        if raw_url and not raw_url.startswith("{{"):
            p = urlparse(raw_url)
            if p.scheme.lower() == "http" and (p.hostname or "").lower() not in LOOPBACK:
                findings.append(Finding("POSTMAN-HTTP-URL", f"Request '{label}' uses plaintext HTTP", "medium", "verified", label, "Plaintext request URL exposes API traffic.", "Switch collection requests to `https://`.", "CWE-319", "high"))

        if isinstance(url_obj, dict):
            for qp in url_obj.get("query") or []:
                if isinstance(qp, dict) and str(qp.get("key", "")).lower() in SENSITIVE_QP:
                    v = str(qp.get("value", ""))
                    if v and not _is_var(v):
                        findings.append(Finding("POSTMAN-LITERAL-QUERY-SECRET", f"Literal secret-like query param '{qp['key']}' in '{label}'", "high", "potential", label, "Value strictly redacted. Query credentials also leak into logs.", "Use Postman `{{variable}}` placeholders and move credentials to headers.", "CWE-798", "high"))

        auth = req.get("auth") or {}
        if isinstance(auth, dict):
            atype = str(auth.get("type", "")).lower()
            if atype in {"bearer", "basic", "apikey"}:
                for entry in auth.get(atype) or []:
                    if isinstance(entry, dict) and entry.get("key") in {"token", "password", "value"}:
                        val = str(entry.get("value", ""))
                        if val and not _is_var(val):
                            findings.append(Finding("POSTMAN-HARDCODED-AUTH", f"Hardcoded {atype} credential in '{label}'", "high", "potential", label, "Literal credential found in exported collection (value strictly redacted).", "Replace with `{{env_var}}` placeholder and rotate the exposed credential.", "CWE-798", "high"))

        for hdr in req.get("header") or []:
            if not isinstance(hdr, dict):
                continue
            hk = str(hdr.get("key", "")).lower()
            hv = str(hdr.get("value", "")).strip()
            if hk in {"authorization", "x-api-key", "api-key"} and hv:
                tok_part = hv.split()[-1] if " " in hv else hv
                if tok_part and not _is_var(tok_part):
                    findings.append(Finding("POSTMAN-HARDCODED-HEADER", f"Hardcoded auth header '{hdr.get('key')}' in '{label}'", "high", "potential", label, "Literal header credential found (value strictly redacted).", "Replace with `{{secret_var}}` and rotate the credential.", "CWE-798", "high"))

        if (item.get("protocolProfileBehavior") or {}).get("strictSSL") is False:
            findings.append(Finding("POSTMAN-STRICT-SSL-OFF", f"strictSSL disabled on request '{label}'", "medium", "verified", label, "Disabling TLS verification masks certificate issues.", "Re-enable strict SSL verification.", "CWE-295", "high"))


def audit_collection(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    items = data.get("item")
    if not isinstance(items, list):
        raise ValueError("Postman collection JSON must contain an 'item' array.")
    findings: list[Finding] = []
    stats = {"requests": 0}
    _walk_items(items, findings, stats)
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"requests_audited": stats["requests"], "secrets_redacted": True}, limitations=["Does not inspect Postman environment files unless scanned separately with secret_pattern_scanner.py."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Postman Collection v2.1 JSON exports offline.")
    parser.add_argument("--input", required=True, help="Path to Postman collection JSON.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Collection not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Collection root must be a JSON object.")
        report = audit_collection(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid Postman JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
