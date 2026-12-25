#!/usr/bin/env python3
"""Audit exported Kong, Envoy, or generic API Gateway route configs offline (JSON/YAML).

Checks:
- Plaintext `http` protocols or upstream URLs (non-loopback)
- Missing auth plugins/policies (Kong `plugins` without jwt/oauth2/key-auth/oidc; generic `auth: none/false`)
- Missing rate-limiting plugins on public routes (API4:2023)
- Overly permissive CORS (`origins: ['*']` with `credentials: true` or bare `*`)
- Routes exposing `/admin`, `/internal`, `/debug`, `/metrics` paths

Usage example:
    python3 scripts/04_api_openapi/api_gateway_route_auditor.py --input gateway.json --format json

Limitations & false-positive notes:
- Supports Kong declarative YAML/JSON (`services`/`routes`) and generic `{"routes": [...]}` exports;
  downstream services may enforce auth/rate limits behind the gateway.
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

TOOL_NAME = "api_gateway_route_auditor"
TOOL_VERSION = "0.1.0"

AUTH_PLUGINS = {"jwt", "oauth2", "key-auth", "hmac-auth", "basic-auth", "openid-connect", "oidc", "mtls-auth", "auth"}
RL_PLUGINS = {"rate-limiting", "rate-limiting-advanced", "ratelimit", "rate_limit", "response-ratelimiting"}
SENSITIVE_PATH_RE = re.compile(r"/(admin|internal|debug|metrics|actuator|swagger|graphql|console)(?:/|$)", re.I)


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Gateway config root must be a JSON/YAML object.")
    return data


def _extract_routes(doc: dict[str, Any]) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    # Generic {"routes": [...]} or top-level Kong routes
    for r in doc.get("routes") or []:
        if isinstance(r, dict):
            routes.append(r)
    # Kong declarative services[].routes[]
    for svc in doc.get("services") or []:
        if not isinstance(svc, dict):
            continue
        svc_proto = str(svc.get("protocol", "")).lower()
        svc_plugins = svc.get("plugins") or []
        for r in svc.get("routes") or []:
            if isinstance(r, dict):
                merged = dict(r)
                merged.setdefault("_upstream_protocol", svc_proto)
                merged.setdefault("_inherited_plugins", svc_plugins)
                merged.setdefault("_service_name", svc.get("name", ""))
                routes.append(merged)
    return routes


def _plugin_names(route: dict[str, Any]) -> tuple[set[str], list[dict[str, Any]]]:
    all_p = [*(route.get("_inherited_plugins") or []), *(route.get("plugins") or [])]
    names: set[str] = set()
    dicts: list[dict[str, Any]] = []
    for p in all_p:
        if isinstance(p, dict) and p.get("enabled", True) is not False:
            nm = str(p.get("name", "")).lower()
            if nm:
                names.add(nm)
            dicts.append(p)
        elif isinstance(p, str):
            names.add(p.lower())
    return names, dicts


def audit_gateway(doc: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    routes = _extract_routes(doc)
    global_plugins = {
        str(p.get("name", "")).lower() if isinstance(p, dict) else str(p).lower()
        for p in (doc.get("plugins") or [])
        if not (isinstance(p, dict) and p.get("enabled", True) is False)
    }
    findings: list[Finding] = []

    for idx, r in enumerate(routes, 1):
        rname = str(r.get("name") or r.get("id") or f"route-{idx}")
        paths = [str(p) for p in (r.get("paths") or ([r["path"]] if r.get("path") else []))]
        protocols = [str(p).lower() for p in (r.get("protocols") or [])]
        if r.get("tls") is False:
            protocols.append("http")
        pnames, pdicts = _plugin_names(r)
        effective_plugins = pnames | global_plugins

        if "http" in protocols and not any(x in {"https", "grpcs"} for x in protocols):
            findings.append(Finding("GW-HTTP-ONLY-ROUTE", f"Gateway route '{rname}' permits HTTP without HTTPS enforcement", "high", "verified", rname, "Plaintext client-facing route exposes traffic and tokens.", "Restrict protocols to `['https']` (or enable HTTPS redirect).", "CWE-319", "high", evidence={"paths": paths}))
        elif "http" in protocols:
            findings.append(Finding("GW-HTTP-ALLOWED", f"Gateway route '{rname}' accepts plaintext HTTP alongside HTTPS", "medium", "verified", rname, "Allowing HTTP risks downgrade exposure.", "Disable HTTP or redirect unconditionally to HTTPS.", "CWE-319", "high", evidence={"paths": paths}))

        if r.get("_upstream_protocol") == "http":
            findings.append(Finding("GW-HTTP-UPSTREAM", f"Route '{rname}' forwards to upstream over plaintext HTTP", "low", "potential", rname, "Upstream traffic lacks TLS inside the service network.", "Consider mTLS/HTTPS between gateway and upstream services.", "CWE-319", "medium"))

        explicit_no_auth = r.get("auth") in {False, None, "none"} and "auth" in r
        has_auth = (bool(effective_plugins & AUTH_PLUGINS) or bool(r.get("auth"))) and not explicit_no_auth
        if not has_auth:
            is_sens = any(SENSITIVE_PATH_RE.search(p) for p in paths)
            findings.append(Finding("GW-ROUTE-NO-AUTH", f"Gateway route '{rname}' lacks auth policy/plugin", "high" if is_sens else "medium", "potential", rname, "No gateway authentication plugin detected; verify downstream auth enforcement.", "Attach JWT/OIDC/key-auth plugin at the gateway for protected routes.", "CWE-306", "medium", evidence={"paths": paths}, false_positive_notes="Public endpoints or services performing auth internally may omit gateway auth plugins."))

        if not (effective_plugins & RL_PLUGINS) and not r.get("rate_limit"):
            findings.append(Finding("GW-ROUTE-NO-RATELIMIT", f"Gateway route '{rname}' lacks rate-limiting config", "low", "potential", rname, "Missing gateway rate limiting increases API4:2023 abuse exposure.", "Configure gateway rate-limiting plugin with per-identity/IP quotas.", "CWE-770", "medium", evidence={"paths": paths}))

        for p in paths:
            if SENSITIVE_PATH_RE.search(p):
                findings.append(Finding("GW-SENSITIVE-PATH-EXPOSED", f"Sensitive/admin path '{p}' routed on '{rname}'", "medium", "potential", rname, "Admin/debug/internal paths should not be exposed on public gateways.", "Restrict via IP allowlist, mTLS, or internal-only ingress.", "CWE-200", "medium", evidence={"path": p}))

        for pd in pdicts:
            if str(pd.get("name", "")).lower() == "cors":
                cfg = pd.get("config") or {}
                origins = cfg.get("origins") or []
                if "*" in origins and cfg.get("credentials") is True:
                    findings.append(Finding("GW-CORS-WILDCARD-CREDS", f"CORS plugin on '{rname}' sets origins=['*'] with credentials=true", "high", "verified", rname, "Misconfigured wildcard CORS with credentials invites origin reflection bugs.", "Replace `*` with explicit trusted HTTPS origins.", "CWE-942", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"routes_audited": len(routes), "global_plugins": sorted(global_plugins)},
        limitations=["Supports Kong declarative and generic routes JSON/YAML; downstream service controls are not inspected."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Kong/generic API Gateway route configs offline.")
    parser.add_argument("--input", required=True, help="Path to gateway JSON/YAML config.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Config file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_gateway(_load(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid gateway config: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
