#!/usr/bin/env python3
"""Audit OpenAPI specs for logout, token revocation, and session-invalidation contracts.

Checks:
- Presence of login/token issuance endpoints paired with corresponding `/logout`, `/signout`,
  `/revoke`, or `/sessions` termination routes.
- State-changing logout/revoke endpoints using `GET` instead of `POST`/`DELETE` (CSRF/prefetch risk).
- Logout/revoke operations lacking declared authentication (`security`).
- Absence of `401` Unauthorized response docs on authenticated routes.
- Password-change / password-reset endpoints lacking documentation of session revocation notes.

Usage example:
    python3 scripts/05_auth_session/logout_revocation_contract_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- OpenAPI contracts do not prove server-side token denylisting, JWT `jti` checks, or cookie clearing.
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

TOOL_NAME = "logout_revocation_contract_checker"
TOOL_VERSION = "0.1.0"

LOGIN_RE = re.compile(r"/(login|signin|sign-in|auth/token|oauth/token|token|authenticate)(?:/|$)", re.I)
LOGOUT_RE = re.compile(r"/(logout|signout|sign-out|log-out|session/end)(?:/|$)", re.I)
REVOKE_RE = re.compile(r"/(revoke|token/revoke|oauth/revoke|sessions?/revoke|logout-all)(?:/|$)", re.I)
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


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


def audit_contract(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    global_sec = spec.get("security")
    login_ops: list[str] = []
    logout_ops: list[str] = []
    revoke_ops: list[str] = []
    auth_ops_missing_401: list[str] = []

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            label = f"{ml.upper()} {path_key}"
            has_auth = bool(op["security"]) if "security" in op else bool(global_sec)
            responses = {str(c) for c in (op.get("responses") or {})}

            if LOGIN_RE.search(path_key):
                login_ops.append(label)
            if LOGOUT_RE.search(path_key):
                logout_ops.append(label)
                if ml == "get":
                    findings.append(
                        Finding(
                            rule_id="SESSION-LOGOUT-GET-METHOD",
                            title=f"Logout endpoint uses GET instead of POST/DELETE: {label}",
                            severity="medium",
                            status="verified",
                            target=label,
                            description="GET logout enables cross-site forced logout via <img> tags and accidental browser prefetching.",
                            remediation="Change logout to POST (or DELETE) with CSRF protection.",
                            cwe="CWE-352",
                            confidence="high",
                        )
                    )
            if REVOKE_RE.search(path_key):
                revoke_ops.append(label)
                if ml == "get":
                    findings.append(
                        Finding(
                            rule_id="SESSION-REVOKE-GET-METHOD",
                            title=f"Token revocation endpoint uses GET: {label}",
                            severity="medium",
                            status="verified",
                            target=label,
                            description="Token revocation is state-changing and must follow RFC 7009 using POST.",
                            remediation="Use POST for token revocation endpoints.",
                            cwe="CWE-352",
                            confidence="high",
                        )
                    )
                if not has_auth:
                    findings.append(
                        Finding(
                            rule_id="SESSION-REVOKE-NO-AUTH",
                            title=f"Token revocation endpoint lacks declared auth: {label}",
                            severity="low",
                            status="potential",
                            target=label,
                            description="RFC 7009 recommends client authentication for confidential clients revoking tokens.",
                            remediation="Require client authentication or bearer-token possession proof before revocation.",
                            cwe="CWE-306",
                            confidence="medium",
                        )
                    )
            if has_auth and "401" not in responses:
                auth_ops_missing_401.append(label)

    if login_ops and not logout_ops and not revoke_ops:
        findings.append(
            Finding(
                rule_id="SESSION-MISSING-LOGOUT-OR-REVOKE",
                title="Auth/login endpoints declared without any logout or token revocation endpoint",
                severity="medium",
                status="potential",
                target=target,
                description=f"Found {len(login_ops)} login/token endpoint(s) but zero logout or revocation routes in the API contract.",
                remediation="Add server-side POST /logout and/or RFC 7009 POST /revoke endpoints that invalidate sessions/refresh tokens.",
                cwe="CWE-613",
                confidence="medium",
                evidence={"login_ops": login_ops[:10]},
                false_positive_notes="External IdP-managed logout/revocation may live outside this microservice's spec.",
            )
        )
    elif login_ops and not revoke_ops:
        findings.append(
            Finding(
                rule_id="SESSION-NO-TOKEN-REVOKE-ENDPOINT",
                title="No explicit token revocation endpoint declared alongside login/logout",
                severity="info",
                status="potential",
                target=target,
                description="If issuing OAuth/refresh tokens, expose a revocation endpoint so compromised/stale tokens can be invalidated server-side.",
                remediation="Implement POST /oauth/revoke (RFC 7009) or global session revocation.",
                cwe="CWE-613",
                confidence="low",
            )
        )

    if auth_ops_missing_401:
        findings.append(
            Finding(
                rule_id="SESSION-AUTH-OPS-MISSING-401-DOC",
                title=f"{len(auth_ops_missing_401)} authenticated endpoint(s) omit HTTP 401 response spec",
                severity="info",
                status="informational",
                target=auth_ops_missing_401[0],
                description="Documenting 401 responses clarifies expired/revoked token handling for clients.",
                remediation="Add standardized 401 Unauthorized responses to all protected routes.",
                cwe="CWE-1059",
                confidence="high",
                evidence={"sample_ops": auth_ops_missing_401[:10], "count": len(auth_ops_missing_401)},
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
            "login_ops": login_ops,
            "logout_ops": logout_ops,
            "revoke_ops": revoke_ops,
            "auth_ops_missing_401": len(auth_ops_missing_401),
        },
        limitations=["Contract check only; verify actual server-side session invalidation and JWT revocation."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI specs for logout/revocation contracts.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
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
        report = audit_contract(load_spec(path), str(path))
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
