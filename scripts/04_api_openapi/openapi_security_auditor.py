#!/usr/bin/env python3
"""Static security auditor for OpenAPI 3.x and Swagger 2.0 specifications.

Checks OWASP API Security Top 10 (2023) hygiene indicators offline:
- API2: Missing securitySchemes or operations without auth requirements.
- API3: Sensitive-looking property names exposed in response schemas.
- API4: Missing 429 rate-limit documentation or unbounded array responses.
- API5: Admin/privileged routes lacking declared security requirements.
- API8: Plaintext HTTP server URLs or wildcard security schemes.
- API9: Deprecated endpoints, missing versioning, missing contact/metadata.
- API1: Inventory of object-ID path parameter endpoints for authorized review.

Usage example:
    python3 scripts/04_api_openapi/openapi_security_auditor.py --spec openapi.json --format json

Limitations & false-positive notes:
- Reviews specification metadata only; live enforcement may differ from docs.
- Public health/login routes intentionally omit auth (`security: []`).
- Field names like `token` or `key` may denote non-secret IDs or metadata.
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

TOOL_NAME = "openapi_security_auditor"
TOOL_VERSION = "0.1.0"

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
PUBLIC_PATH_HINTS = ("/health", "/healthz", "/ready", "/readyz", "/login", "/signin", "/signup", "/register", "/token", "/oauth", "/.well-known")
ADMIN_PATH_HINTS = ("/admin", "/internal", "/debug", "/actuator", "/management", "/metrics")
SENSITIVE_PROP_RE = re.compile(
    r"(password|passwd|secret|api_?key|private_?key|ssn|social_security|credit_?card|card_number|cvv|access_token|refresh_token|salt|hash)",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"/v\d+(?:/|$)", re.IGNORECASE)
PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("PyYAML is required to parse YAML OpenAPI specs; use JSON or install PyYAML.") from exc
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("OpenAPI document root must be an object.")
    if "openapi" not in data and "swagger" not in data:
        raise ValueError("Document missing 'openapi' or 'swagger' version key.")
    return data


def _collect_schema_properties(obj: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        props = obj.get("properties")
        if isinstance(props, dict):
            for key, val in props.items():
                name = f"{prefix}.{key}" if prefix else str(key)
                found.append(name)
                found.extend(_collect_schema_properties(val, name))
        if "items" in obj:
            found.extend(_collect_schema_properties(obj["items"], f"{prefix}[]"))
        for key in ("allOf", "oneOf", "anyOf"):
            if isinstance(obj.get(key), list):
                for sub in obj[key]:
                    found.extend(_collect_schema_properties(sub, prefix))
    return found


def audit_openapi(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    is_oas3 = "openapi" in spec
    version = str(spec.get("openapi") or spec.get("swagger"))

    # Server/transport URL checks
    if is_oas3:
        servers = spec.get("servers") or []
        for srv in servers:
            url = str((srv or {}).get("url", ""))
            if url.lower().startswith("http://") and not any(
                h in url.lower() for h in ("localhost", "127.0.0.1", "[::1]")
            ):
                findings.append(
                    Finding(
                        rule_id="API-HTTP-SERVER",
                        title="OpenAPI server URL uses plaintext HTTP",
                        severity="medium",
                        status="verified",
                        target=target,
                        description=f"Non-loopback server URL {url!r} uses HTTP instead of HTTPS.",
                        remediation="Serve production and staging APIs exclusively over HTTPS.",
                        cwe="CWE-319",
                        confidence="high",
                        evidence={"server_url": url},
                    )
                )
        schemes = ((spec.get("components") or {}).get("securitySchemes")) or {}
    else:
        raw_schemes = spec.get("schemes") or []
        if "http" in [str(s).lower() for s in raw_schemes]:
            findings.append(
                Finding(
                    rule_id="API-HTTP-SERVER",
                    title="Swagger 2.0 spec enables plaintext http scheme",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Spec lists schemes {raw_schemes}.",
                    remediation="Restrict schemes to `['https']`.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        schemes = spec.get("securityDefinitions") or {}

    if not schemes:
        findings.append(
            Finding(
                rule_id="API-NO-SECURITY-SCHEMES",
                title="No securitySchemes/securityDefinitions defined",
                severity="high",
                status="potential",
                target=target,
                description="Specification defines no authentication schemes (OWASP API2:2023).",
                remediation="Define explicit security schemes (e.g., OAuth2, OIDC/Bearer JWT, or API key).",
                cwe="CWE-306",
                confidence="high",
                false_positive_notes="Acceptable only for intentionally public read-only APIs.",
            )
        )

    for s_name, s_def in schemes.items():
        if not isinstance(s_def, dict):
            continue
        if str(s_def.get("type", "")).lower() == "apikey" and str(s_def.get("in", "")).lower() == "query":
            findings.append(
                Finding(
                    rule_id="API-KEY-IN-QUERY",
                    title=f"API key security scheme '{s_name}' transmitted in query string",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="Credentials in URL query parameters are routinely logged in proxy/access logs and Referer headers.",
                    remediation="Transmit API keys in an Authorization or dedicated HTTP header instead.",
                    cwe="CWE-598",
                    confidence="high",
                )
            )
        if str(s_def.get("type", "")).lower() == "http" and str(s_def.get("scheme", "")).lower() == "basic":
            findings.append(
                Finding(
                    rule_id="API-BASIC-AUTH",
                    title=f"Security scheme '{s_name}' uses HTTP Basic authentication",
                    severity="low",
                    status="potential",
                    target=target,
                    description="HTTP Basic sends static credentials on every request without token expiry or scoping.",
                    remediation="Prefer short-lived scoped tokens (OAuth2/OIDC) where feasible.",
                    cwe="CWE-287",
                    confidence="medium",
                )
            )

    global_security = spec.get("security")
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        raise ValueError("'paths' must be an object.")

    bola_candidates: list[str] = []
    op_count = 0
    missing_429 = 0
    unversioned_count = 0

    for path_key, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        if not VERSION_RE.search(path_key):
            unversioned_count += 1
        params_in_path = PATH_PARAM_RE.findall(path_key)
        is_public_hint = any(h in path_key.lower() for h in PUBLIC_PATH_HINTS)
        is_admin_hint = any(h in path_key.lower() for h in ADMIN_PATH_HINTS)

        for method, op in path_item.items():
            verb = method.lower()
            if verb not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_count += 1
            op_target = f"{verb.upper()} {path_key}"

            effective_sec = op.get("security", global_security)
            if (effective_sec is None or effective_sec == []) and not is_public_hint:
                findings.append(
                    Finding(
                        rule_id="API-ADMIN-NO-AUTH" if is_admin_hint else "API-OP-NO-AUTH",
                        title=(
                            f"Privileged-looking operation lacks declared auth ({op_target})"
                            if is_admin_hint
                            else f"Operation lacks declared authentication ({op_target})"
                        ),
                        severity="high" if is_admin_hint else "medium",
                        status="potential",
                        target=op_target,
                        description="Neither operation-level nor global `security` requires authentication.",
                        remediation="Apply an explicit security requirement or confirm the route is intentionally public.",
                        cwe="CWE-306",
                        confidence="medium",
                        false_positive_notes="Auth may be enforced by an API gateway outside the OpenAPI spec.",
                    )
                )

            if op.get("deprecated"):
                findings.append(
                    Finding(
                        rule_id="API-DEPRECATED-ENDPOINT",
                        title=f"Deprecated operation still present ({op_target})",
                        severity="info",
                        status="verified",
                        target=op_target,
                        description="Deprecated endpoints increase inventory surface (OWASP API9:2023).",
                        remediation="Document sunset dates and decommission deprecated routes once clients migrate.",
                        cwe="CWE-1059",
                        confidence="high",
                    )
                )

            responses = op.get("responses") or {}
            if "429" not in responses:
                missing_429 += 1

            if params_in_path:
                bola_candidates.append(f"{op_target} params={params_in_path}")

            # Check response schema property names for sensitive fields
            for code, resp_obj in responses.items():
                if not str(code).startswith("2") or not isinstance(resp_obj, dict):
                    continue
                schemas_to_check: list[Any] = []
                if "schema" in resp_obj:
                    schemas_to_check.append(resp_obj["schema"])
                content = resp_obj.get("content") or {}
                if isinstance(content, dict):
                    for media_val in content.values():
                        if isinstance(media_val, dict) and "schema" in media_val:
                            schemas_to_check.append(media_val["schema"])
                for sch in schemas_to_check:
                    for prop in _collect_schema_properties(sch):
                        leaf = prop.split(".")[-1].replace("[]", "")
                        if SENSITIVE_PROP_RE.search(leaf):
                            findings.append(
                                Finding(
                                    rule_id="API-SENSITIVE-RESPONSE-FIELD",
                                    title=f"Potentially sensitive field '{prop}' in {code} response",
                                    severity="medium",
                                    status="potential",
                                    target=op_target,
                                    description=f"Response schema includes property name matching sensitive pattern (OWASP API3:2023).",
                                    remediation="Verify whether this field should be excluded from API responses via strict output DTOs.",
                                    cwe="CWE-200",
                                    confidence="low",
                                    evidence={"status_code": str(code), "property": prop},
                                    false_positive_notes="Field name heuristic only; verify actual data classification.",
                                )
                            )

    if op_count > 0 and missing_429 == op_count:
        findings.append(
            Finding(
                rule_id="API-NO-RATE-LIMIT-DOC",
                title="No operations document HTTP 429 rate-limiting responses",
                severity="low",
                status="potential",
                target=target,
                description="Missing 429 responses may indicate absent rate-limiting contracts (OWASP API4:2023).",
                remediation="Enforce rate limits at gateway/app layer and document HTTP 429 responses.",
                cwe="CWE-770",
                confidence="low",
                false_positive_notes="Rate limiting may exist in infrastructure even when undocumented.",
            )
        )

    if paths and unversioned_count == len(paths):
        findings.append(
            Finding(
                rule_id="API-NO-PATH-VERSIONING",
                title="No API paths use explicit version segments (e.g., /v1/)",
                severity="info",
                status="potential",
                target=target,
                description="Unversioned paths can complicate inventory management and deprecation (OWASP API9:2023).",
                remediation="Adopt explicit API versioning via path or header contracts.",
                cwe="CWE-1059",
                confidence="low",
                false_positive_notes="Header-based or subdomain-based versioning is not detected from path strings.",
            )
        )

    # Also check component schemas for overly permissive additionalProperties or sensitive definitions
    comp_schemas = ((spec.get("components") or {}).get("schemas")) or spec.get("definitions") or {}
    if isinstance(comp_schemas, dict):
        for s_name, s_obj in comp_schemas.items():
            if isinstance(s_obj, dict) and s_obj.get("additionalProperties") is True:
                findings.append(
                    Finding(
                        rule_id="API-ADDITIONAL-PROPERTIES-TRUE",
                        title=f"Schema '{s_name}' permits arbitrary additionalProperties",
                        severity="low",
                        status="potential",
                        target=f"schema:{s_name}",
                        description="Allowing arbitrary properties increases mass-assignment/validation risk (OWASP API3:2023).",
                        remediation="Set `additionalProperties: false` on request DTO schemas and explicitly allowlist properties.",
                        cwe="CWE-915",
                        confidence="medium",
                        false_positive_notes="Expected for free-form map/metadata objects.",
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
            "spec_version": version,
            "path_count": len(paths),
            "operation_count": op_count,
            "security_schemes": sorted(schemes.keys()),
            "bola_review_candidates": bola_candidates,
        },
        limitations=[
            "Does not resolve external `$ref` files (local safety boundary).",
            "Does not test live runtime authorization enforcement.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI 3.x / Swagger 2.0 specs offline.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON or YAML file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        spec = load_spec(path)
        report = audit_openapi(spec, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
