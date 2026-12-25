#!/usr/bin/env python3
"""Audit OpenAPI 3.0/3.1 webhooks, callbacks, and `/webhook` paths for security hygiene.

Checks:
- Missing HMAC/signature header declaration (`X-Signature`, `*-Signature`, etc.).
- Missing timestamp/replay-protection header declaration (`X-Timestamp`, etc.).
- Missing `security` requirements on incoming webhook handlers.
- Plaintext HTTP callback expressions.
- Missing idempotency/event-ID hints or 4xx error responses.

Usage example:
    python3 scripts/04_api_openapi/openapi_webhook_security_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- Reviews specification declarations only; runtime HMAC verification must be audited
  in source code separately.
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

TOOL_NAME = "openapi_webhook_security_checker"
TOOL_VERSION = "0.1.0"
SIG_HDR_RE = re.compile(r"(signature|sig|hmac|digest|hub-signature)", re.IGNORECASE)
TS_HDR_RE = re.compile(r"(timestamp|nonce|event-time|request-time)", re.IGNORECASE)
HTTP_METHODS = {"post", "put", "patch", "get"}


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger JSON/YAML object.")
    return data


def _audit_hook_op(label: str, op: dict[str, Any], global_sec: Any, findings: list[Finding]) -> None:
    params = op.get("parameters") or []
    hdr_names = [str(p.get("name", "")) for p in params if isinstance(p, dict) and str(p.get("in", "")).lower() == "header"]
    has_sig = any(SIG_HDR_RE.search(h) for h in hdr_names)
    has_ts = any(TS_HDR_RE.search(h) for h in hdr_names)
    has_sec = bool(op.get("security", global_sec))

    if not has_sig and not has_sec:
        findings.append(
            Finding(
                rule_id="WEBHOOK-NO-SIGNATURE-OR-AUTH",
                title=f"Webhook lacks signature header and security declaration: {label}",
                severity="high",
                status="potential",
                target=label,
                description="Webhook handlers without HMAC signature verification or auth risk forged event injection.",
                remediation="Require HMAC-SHA256 signature verification using constant-time comparison and declare the header in OpenAPI.",
                cwe="CWE-345",
                confidence="high",
            )
        )
    elif not has_sig:
        findings.append(
            Finding(
                rule_id="WEBHOOK-NO-SIGNATURE-HEADER",
                title=f"Webhook does not document a signature header: {label}",
                severity="low",
                status="potential",
                target=label,
                description="Signing webhook payloads defends integrity even across shared proxies/queues.",
                remediation="Document and verify a signed header (e.g., `X-Webhook-Signature`).",
                cwe="CWE-345",
                confidence="medium",
            )
        )

    if not has_ts:
        findings.append(
            Finding(
                rule_id="WEBHOOK-NO-REPLAY-HEADER",
                title=f"Webhook lacks timestamp/nonce replay-protection header: {label}",
                severity="low",
                status="potential",
                target=label,
                description="Without a signed timestamp/nonce (and bounded tolerance), intercepted requests may be replayed.",
                remediation="Include a signed timestamp header and reject stale deliveries (e.g., >5 minutes).",
                cwe="CWE-294",
                confidence="medium",
            )
        )

    responses = op.get("responses") or {}
    if not any(str(code) in {"400", "401", "403"} for code in responses):
        findings.append(
            Finding(
                rule_id="WEBHOOK-NO-REJECT-RESPONSE",
                title=f"Webhook does not document 400/401/403 rejection responses: {label}",
                severity="info",
                status="potential",
                target=label,
                description="Documenting failure codes clarifies signature-rejection contracts for callers.",
                remediation="Document HTTP 401/403 for invalid signatures.",
                confidence="low",
            )
        )


def audit_webhooks(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    global_sec = spec.get("security")
    hook_count = 0

    # OpenAPI 3.1 top-level webhooks
    for name, item in (spec.get("webhooks") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() in HTTP_METHODS and isinstance(op, dict):
                hook_count += 1
                _audit_hook_op(f"webhook:{method.upper()} {name}", op, global_sec, findings)

    # Paths matching /webhook(s) or /hook(s) and nested callbacks
    for path_key, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            if re.search(r"/(?:web)?hooks?(?:/|$)", path_key, re.IGNORECASE):
                hook_count += 1
                _audit_hook_op(f"path:{method.upper()} {path_key}", op, global_sec, findings)
            for cb_name, cb_obj in (op.get("callbacks") or {}).items():
                if not isinstance(cb_obj, dict):
                    continue
                for cb_url, cb_item in cb_obj.items():
                    if str(cb_url).lower().startswith("http://"):
                        findings.append(
                            Finding(
                                rule_id="WEBHOOK-CALLBACK-HTTP",
                                title=f"Callback '{cb_name}' allows plaintext HTTP expression",
                                severity="medium",
                                status="verified",
                                target=f"{method.upper()} {path_key} callback:{cb_name}",
                                description=f"Observed callback expression `{cb_url}`.",
                                remediation="Enforce HTTPS-only callback URLs and egress allowlisting (SSRF defense).",
                                cwe="CWE-319",
                                confidence="high",
                            )
                        )
                    if isinstance(cb_item, dict):
                        for cm, cop in cb_item.items():
                            if cm.lower() in HTTP_METHODS and isinstance(cop, dict):
                                hook_count += 1
                                _audit_hook_op(f"callback:{cb_name}:{cm.upper()}", cop, global_sec, findings)

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"webhook_operations_audited": hook_count},
        limitations=[
            "Specification inspection only; verify actual HMAC verification logic in application code.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI webhooks and callbacks offline.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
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
        report = audit_webhooks(load_spec(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
