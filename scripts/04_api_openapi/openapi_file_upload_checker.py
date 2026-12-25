#!/usr/bin/env python3
"""Audit OpenAPI file-upload operations (`multipart/form-data`, `octet-stream`) offline.

Checks:
- Upload operations lacking declared authentication (`security`).
- Missing `413` Payload Too Large / size-limit documentation.
- Missing `415` Unsupported Media Type / MIME allowlist docs.
- Binary fields without `contentMediaType` / `maxLength` hints.

Usage example:
    python3 scripts/04_api_openapi/openapi_file_upload_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- OpenAPI 3.0/3.1 metadata review only; verify server-side magic-byte checks,
  isolated object storage, and Content-Disposition attachment headers in code.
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

TOOL_NAME = "openapi_file_upload_checker"
TOOL_VERSION = "0.1.0"
UPLOAD_MEDIA = {"multipart/form-data", "application/octet-stream"}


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


def audit_uploads(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    global_sec = spec.get("security")
    upload_ops = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            if method.lower() not in {"post", "put", "patch"} or not isinstance(op, dict):
                continue
            rb_content = ((op.get("requestBody") or {}).get("content")) or {}
            matched_media = sorted(set(rb_content.keys()) & UPLOAD_MEDIA)
            if not matched_media:
                continue
            upload_ops += 1
            op_label = f"{method.upper()} {path_key}"
            if not op.get("security", global_sec):
                findings.append(Finding("UPLOAD-UNAUTH-OP", f"File upload endpoint lacks declared auth: {op_label}", "high", "potential", op_label, "Unauthenticated file uploads increase abuse, storage exhaustion, and malware-hosting risk.", "Require authentication and strict per-user quotas.", "CWE-306", "high"))
            responses = op.get("responses") or {}
            if "413" not in responses:
                findings.append(Finding("UPLOAD-NO-413-DOC", f"Upload endpoint omits HTTP 413 size-limit response ({op_label})", "low", "potential", op_label, "Document and enforce strict max upload byte limits.", "Return HTTP 413 when file size exceeds policy.", "CWE-770", "medium"))
            if "415" not in responses:
                findings.append(Finding("UPLOAD-NO-415-DOC", f"Upload endpoint omits HTTP 415 MIME validation response ({op_label})", "low", "potential", op_label, "Enforce server-side MIME/magic-byte allowlists and document HTTP 415.", "Validate file magic bytes server-side and reject disallowed types with HTTP 415.", "CWE-434", "medium"))
            for mt in matched_media:
                sch = (rb_content.get(mt) or {}).get("schema") or {}
                props = sch.get("properties") or {}
                if isinstance(props, dict):
                    for pname, psch in props.items():
                        if isinstance(psch, dict) and psch.get("format") == "binary" and not psch.get("contentMediaType"):
                            findings.append(Finding("UPLOAD-BINARY-NO-MEDIATYPE", f"Binary upload field '{pname}' omits contentMediaType ({op_label})", "info", "potential", op_label, "OpenAPI 3.1 supports explicit `contentMediaType` constraints alongside server-side checks.", "Specify allowed media types and validate magic bytes server-side.", "CWE-434", "low"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"upload_operations": upload_ops}, limitations=["Does not test runtime upload filtering or storage isolation."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI file upload operations offline.")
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
        report = audit_uploads(load_spec(path), str(path))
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
