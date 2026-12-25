#!/usr/bin/env python3
"""Offline OpenAPI 3.x webhook/callback URL-property SSRF hygiene auditor (API7:2023).

Flags outbound URL/webhook/callback fields inside OpenAPI request schemas lacking:
- `format: uri`
- HTTPS `pattern` constraint (`^https://`)
- OpenAPI `callbacks` / `webhooks` sections omitting signature-header declarations

Usage example:
    python3 scripts/13_web_api_elite/openapi_webhook_callback_ssrf_auditor.py --spec openapi.json --format json

Limitations & false-positive notes:
- Offline contract review only; runtime DNS/egress allowlists are not visible in OpenAPI.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "openapi_webhook_callback_ssrf_auditor"
TOOL_VERSION = "0.1.0"
URL_PROP_RE = re.compile(r"(?:webhook|callback|target_?url|return_?url|redirect_?url|endpoint_?url|avatar_?url|image_?url)", re.I)


def _walk_schema(obj: Any, loc: str, findings: list[Finding]) -> None:
    if not isinstance(obj, dict):
        return
    for pname, pdef in (obj.get("properties") or {}).items():
        if isinstance(pdef, dict) and URL_PROP_RE.search(str(pname)):
            fmt = str(pdef.get("format") or "").lower()
            pat = str(pdef.get("pattern") or "")
            if fmt != "uri" or not pat.startswith("^https://"):
                findings.append(Finding("API7-UNCONSTRAINED-URL-PROP", f"Property '{pname}' at '{loc}' lacks strict https:// uri contract", "medium", "verified", f"{loc}.{pname}", "Outbound URL/webhook properties without strict HTTPS allowlists raise SSRF risk (OWASP API7:2023).", "Add `format: uri`, `pattern: '^https://...'`, and enforce DNS/IP egress filtering server-side.", "CWE-918", "high"))
        _walk_schema(pdef, f"{loc}.{pname}", findings)


def audit_spec(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for sname, sdef in sorted(((spec.get("components") or {}).get("schemas") or {}).items()):
        _walk_schema(sdef, f"schema:{sname}", findings)
    for wname, wdef in sorted((spec.get("webhooks") or {}).items()):
        txt = json.dumps(wdef).lower()
        if "signature" not in txt and "hmac" not in txt:
            findings.append(Finding("API7-WEBHOOK-NO-SIG-HEADER", f"OpenAPI webhook '{wname}' omits signature/HMAC header declaration", "low", "verified", f"webhook:{wname}", "Documented outbound webhooks should declare HMAC signature verification headers.", "Sign webhook payloads with HMAC-SHA256 + timestamp tolerance.", "CWE-345", "high"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-openapi", target, started, utc_now_iso(), findings, {"schemas_checked": len((spec.get("components") or {}).get("schemas") or {})}, ["Offline OpenAPI contract review only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI webhook/callback URL properties for SSRF hygiene.")
    parser.add_argument("--spec", required=True, help="OpenAPI JSON/YAML spec.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        txt = path.read_text(encoding="utf-8")
        if path.suffix.lower() in {".yaml", ".yml"}:
            import yaml

            data = yaml.safe_load(txt)
        else:
            data = json.loads(txt)
        if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
            raise ValueError("Expected OpenAPI/Swagger object.")
        report = audit_spec(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
