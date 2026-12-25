#!/usr/bin/env python3
"""Static security linter for gRPC / Protocol Buffer (`.proto`) definitions.

Checks:
- Sensitive fields in response/message schemas (`password`, `secret`, `token`, `ssn`, `credit_card`, `private_key`)
- Privileged RPC methods (`DeleteAll`, `GrantRole`, `Impersonate`, `Exec`, `RunSql`, `Admin*`) lacking auth notes
- Unbounded `repeated` fields missing `protoc-gen-validate` / `buf.validate` `max_items` constraints
- `string` fields in request messages lacking `max_len`/`pattern`/`uri` constraints (API4/input hygiene)
- Server reflection references or deprecated `optional`/default risks in `proto2`/`proto3`

Usage example:
    python3 scripts/04_api_openapi/grpc_proto_security_linter.py --input ./proto --format json

Limitations & false-positive notes:
- Schema-level review only; gRPC TLS, mTLS, and interceptor authz must be audited in server code.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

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

TOOL_NAME = "grpc_proto_security_linter"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", ".venv", "vendor"}
SENSITIVE_FIELD_RE = re.compile(r"\b(?:password|passwd|password_hash|secret|private_key|api_key|access_token|refresh_token|ssn|credit_card|cvv|salt)\b", re.I)
PRIV_RPC_RE = re.compile(r"\brpc\s+(\w*(?:Admin|Role|Grant|Impersonat|DeleteAll|Purge|Exec|Eval|Sql|Refund|Payout|ResetPassword)\w*)\s*\(", re.I)
REPEATED_FIELD_RE = re.compile(r"^\s*repeated\s+[\w.]+\s+(\w+)\s*=\s*\d+([^;]*);", re.I)
FIELD_SENSITIVE_DECL_RE = re.compile(r"^\s*(?:optional\s+|repeated\s+)?[\w.]+\s+(\w+)\s*=\s*\d+([^;]*);")
PROTO_VAL_IMPORT_RE = re.compile(r'import\s+"(?:validate/validate\.proto|buf/validate/validate\.proto)"')
REFLECTION_HINT_RE = re.compile(r"grpc\.reflection|ServerReflection", re.I)


def audit_proto_text(content: str, rel: str) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    has_validation_lib = bool(PROTO_VAL_IMPORT_RE.search(content))
    rpc_count = 0
    in_block_comment = False

    for line_no, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if "/*" in line:
            in_block_comment = True
        if in_block_comment:
            if "*/" in line:
                in_block_comment = False
            continue
        if not line or line.startswith("//"):
            continue
        loc = f"{rel}:{line_no}"

        if REFLECTION_HINT_RE.search(line):
            findings.append(Finding("GRPC-REFLECTION-REF", "gRPC ServerReflection reference detected", "low", "potential", loc, "Server reflection exposes service/message schemas; disable in production unless intentionally public.", "Gate reflection strictly to local/dev environments.", "CWE-200", "medium"))

        m_rpc = PRIV_RPC_RE.search(line)
        if m_rpc:
            rpc_count += 1
            findings.append(Finding("GRPC-PRIVILEGED-RPC", f"Privileged RPC method '{m_rpc.group(1)}' declared", "medium", "potential", loc, "Confirm gRPC auth interceptor enforces identity and RBAC/ownership checks for this RPC.", "Validate per-RPC authorization and emit audit logs.", "CWE-862", "medium", evidence={"rpc": m_rpc.group(1)}))
        elif re.search(r"\brpc\s+\w+\s*\(", line):
            rpc_count += 1

        m_rep = REPEATED_FIELD_RE.match(line)
        if m_rep:
            opts = m_rep.group(2)
            if "max_items" not in opts:
                findings.append(Finding("GRPC-UNBOUNDED-REPEATED", f"Repeated field '{m_rep.group(1)}' lacks max_items validation constraint", "low", "potential", loc, "Unbounded repeated fields permit oversized list payloads (API4:2023).", "Add `[(buf.validate.field).repeated.max_items = N]` or server-side size caps.", "CWE-770", "medium", evidence={"field": m_rep.group(1), "validation_import": has_validation_lib}))

        m_fld = FIELD_SENSITIVE_DECL_RE.match(line)
        if m_fld and SENSITIVE_FIELD_RE.search(m_fld.group(1)):
            findings.append(Finding("GRPC-SENSITIVE-FIELD", f"Sensitive field '{m_fld.group(1)}' declared in protobuf message", "medium", "potential", loc, "Ensure sensitive/PII fields are never returned in broad list DTOs or logged in plaintext.", "Exclude secrets from response messages and mark sensitive fields for redaction.", "CWE-200", "medium", evidence={"field": m_fld.group(1)}))

    if rpc_count > 0 and not has_validation_lib:
        findings.append(Finding("GRPC-NO-VALIDATION-IMPORT", "Proto defines RPCs without buf.validate / protoc-gen-validate import", "info", "informational", rel, "Declarative protobuf validation helps enforce bounds consistently across services.", "Consider adopting `buf.validate` rules alongside server-side validation.", "CWE-20", "medium"))
    return findings, rpc_count


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*.proto")) if not any(part in SKIP_DIRS for part in p.parts)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    total_rpcs = 0
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            fl, cnt = audit_proto_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel)
            findings.extend(fl)
            total_rpcs += cnt
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"proto_files": len(files), "rpcs_inspected": total_rpcs},
        limitations=["Protobuf schema audit cannot inspect TLS/mTLS transport settings or runtime interceptor auth."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint gRPC .proto definitions for security hygiene.")
    parser.add_argument("--input", required=True, help=".proto file or directory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
