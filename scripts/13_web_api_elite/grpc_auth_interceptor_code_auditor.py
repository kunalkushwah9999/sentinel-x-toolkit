#!/usr/bin/env python3
"""Static gRPC server TLS, reflection & auth-interceptor auditor (Python/Go/Node).

Flags:
- Plaintext server bindings: `add_insecure_port`, `grpc.ServerCredentials.createInsecure()`, `insecure.NewCredentials()`
- Production server reflection left enabled: `reflection.Register`, `enable_server_reflection`
- Server creation lacking visible unary/stream auth interceptors

Usage example:
    python3 scripts/13_web_api_elite/grpc_auth_interceptor_code_auditor.py --input ./grpc_svc --format json

Limitations & false-positive notes:
- Internal mesh mTLS (Istio/Envoy sidecar) may protect plaintext localhost gRPC ports externally.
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

TOOL_NAME = "grpc_auth_interceptor_code_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "dist", "build"}
SCAN_EXTS = {".py", ".go", ".js", ".ts", ".mjs"}
CTX_RE = re.compile(r"(?:grpc\.server|grpc\.NewServer|add_insecure_port|add_secure_port|@grpc/grpc-js)", re.I)

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("GRPC-INSECURE-PORT", "high", "CWE-319", re.compile(r"(?:add_insecure_port|createInsecure\s*\(|insecure\.NewCredentials\s*\()"), "gRPC server/channel uses insecure plaintext credentials", "Use TLS/mTLS server credentials (`add_secure_port`, `credentials.NewTLS`)."),
    ("GRPC-REFLECTION-ENABLED", "low", "CWE-200", re.compile(r"(?:reflection\.Register|enable_server_reflection)"), "gRPC server reflection enabled (exposes protobuf schema)", "Disable reflection in production or restrict to internal admin networks."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"gRPC configuration pattern '{rule_id}' detected.", rem, cwe, "high" if rule_id == "GRPC-INSECURE-PORT" else "medium"))
    if not re.search(r"(?:interceptor|UnaryInterceptor|StreamInterceptor|interceptors\s*=|authMiddleware)", content, re.I):
        findings.append(Finding("GRPC-NO-AUTH-INTERCEPTOR", "gRPC server lacks visible auth interceptor", "high", "potential", rel, "Missing unary/stream interceptors risks unauthenticated RPC exposure (API2/API5).", "Attach an authentication/RBAC interceptor validating JWT/mTLS identity on every RPC.", "CWE-306", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static gRPC source audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static gRPC server TLS, reflection, and auth-interceptor auditor.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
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
