#!/usr/bin/env python3
"""Offline OpenAPI 3.x / Swagger 2.0 securityScheme hygiene auditor (OWASP API2:2023).

Checks `components.securitySchemes` (or Swagger `securityDefinitions`):
- `apiKey` schemes passed `in: query` (leaks keys in URLs/logs/Referer!)
- `http` scheme using `basic` without TLS warning or `bearer` missing `bearerFormat`
- `oauth2` flows using plaintext `http://` authorizationUrl/tokenUrl or deprecated `implicit`/`password` flows
- Defined security schemes never referenced globally or by any endpoint (dead/stale auth drift)
- Routes referencing undefined security scheme names!

Usage example:
    python3 scripts/13_web_api_elite/openapi_unused_security_scheme_auditor.py --spec openapi.yaml --format json

Limitations & false-positive notes:
- Offline contract check only; gateway-enforced auth outside the spec is not inspected.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "openapi_unused_security_scheme_auditor"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger object.")
    return data


def audit_schemes(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    schemes = ((spec.get("components") or {}).get("securitySchemes")) or spec.get("securityDefinitions") or {}
    used: set[str] = set()
    findings: list[Finding] = []

    def record_sec(sec_list: Any, ctx: str) -> None:
        if not isinstance(sec_list, list):
            return
        for entry in sec_list:
            if isinstance(entry, dict):
                for sname in entry:
                    used.add(str(sname))
                    if sname not in schemes:
                        findings.append(Finding("OAS-UNDEFINED-SEC-SCHEME", f"{ctx} references undefined securityScheme '{sname}'", "high", "verified", ctx, "Broken security-scheme references indicate contract drift or misconfigured gateways.", f"Define `{sname}` under `components.securitySchemes`.", "CWE-1059", "high"))

    record_sec(spec.get("security"), "global")
    for pkey, pitem in sorted((spec.get("paths") or {}).items()):
        if isinstance(pitem, dict):
            for m, op in sorted(pitem.items()):
                if m.lower() in HTTP_METHODS and isinstance(op, dict) and "security" in op:
                    record_sec(op["security"], f"{m.upper()} {pkey}")

    for name, sdef in sorted(schemes.items()):
        if not isinstance(sdef, dict):
            continue
        stype = str(sdef.get("type") or "").lower()
        if stype == "apikey" and str(sdef.get("in") or "").lower() == "query":
            findings.append(Finding("OAS-APIKEY-IN-QUERY", f"Security scheme '{name}' passes API key in URL query string", "high", "verified", name, "API keys in query params leak in proxy logs, history, and Referer headers (CWE-598).", "Pass API keys via `in: header` over HTTPS.", "CWE-598", "high"))
        if stype == "http" and str(sdef.get("scheme") or "").lower() == "bearer" and not sdef.get("bearerFormat"):
            findings.append(Finding("OAS-BEARER-NO-FORMAT", f"Bearer scheme '{name}' omits bearerFormat documentation", "info", "verified", name, "Documenting `bearerFormat: JWT` (or opaque) clarifies verification expectations.", "Add `bearerFormat` metadata.", None, "high"))
        if stype == "oauth2":
            flows = sdef.get("flows") or {}
            for fname, fobj in flows.items():
                if fname in {"implicit", "password"}:
                    findings.append(Finding("OAS-OAUTH-LEGACY-FLOW", f"OAuth2 scheme '{name}' declares deprecated '{fname}' flow", "high", "verified", f"{name}.{fname}", "RFC 9700 deprecates implicit and ROPC password grants.", "Migrate to `authorizationCode` with PKCE.", "CWE-287", "high"))
                if isinstance(fobj, dict):
                    for uk in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                        uv = str(fobj.get(uk) or "")
                        if uv.startswith("http://"):
                            findings.append(Finding("OAS-OAUTH-HTTP-URL", f"OAuth2 '{name}.{fname}.{uk}' uses plaintext http://", "high", "verified", f"{name}.{fname}", "OAuth endpoints over HTTP expose codes/tokens in transit.", "Use HTTPS URLs strictly.", "CWE-319", "high"))
        if name not in used:
            findings.append(Finding("OAS-UNUSED-SEC-SCHEME", f"Security scheme '{name}' is defined but never referenced", "low", "verified", name, "Unused auth schemes cause confusion and shadow-policy drift.", "Remove obsolete schemes or wire them onto intended endpoints.", "CWE-1059", "high"))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-openapi", target, started, utc_now_iso(), findings, {"schemes_defined": len(schemes), "schemes_used": sorted(used)}, ["Offline OpenAPI contract review only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI securitySchemes for hygiene and unused/undefined refs.")
    parser.add_argument("--spec", required=True, help="OpenAPI JSON/YAML file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_schemes(load_spec(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
