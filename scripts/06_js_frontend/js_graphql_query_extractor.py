#!/usr/bin/env python3
r"""Extract embedded GraphQL operations from JS/TS source and build files for security review.

Finds `gql\`...\``, `graphql(\`...\`)`, and string literals containing `query|mutation|subscription`,
then:
- Classifies operation type (`query`, `mutation`, `subscription`) and operation name
- Flags JS template-literal interpolation (`${...}`) inside GraphQL query strings (GraphQL injection risk vs variables!)
- Flags client-side introspection (`__schema` / `__type`) queries
- Measures brace nesting depth and alias count
- Flags sensitive mutation names (`deleteUser`, `grantAdmin`, `resetPassword`, etc.) for authz review

Usage example:
    python3 scripts/06_js_frontend/js_graphql_query_extractor.py \
        --input ./src --format json

Limitations & false-positive notes:
- Regex-based extraction covers common JS/TS tagged templates and string literals; compiled AST
  persisted-query formats require custom loaders.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "js_graphql_query_extractor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".graphql", ".gql"}
MAX_FILE_BYTES = 1_500_000

GQL_TEMPLATE_RE = re.compile(r"(?:gql|graphql)\s*\(?`([\s\S]*?)`", re.I)
GQL_STRING_RE = re.compile(r'"\s*((?:query|mutation|subscription)\s+[A-Za-z0-9_]+\s*[({][^"]{10,1500})"')
OP_HEADER_RE = re.compile(r"\b(query|mutation|subscription)\s*([A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{", re.I)
SENSITIVE_OP_RE = re.compile(r"(admin|role|perm|impersonat|deleteall|purge|refund|payout|transfer|resetpassword|apikey|secret|grant)", re.I)
ALIAS_RE = re.compile(r"(?<!\w)[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:\(|\{)")


def _brace_depth(text: str) -> int:
    cur = 0
    mx = 0
    for ch in text:
        if ch == "{":
            cur += 1
            mx = max(mx, cur)
        elif ch == "}":
            cur = max(0, cur - 1)
    return mx


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        p for p in sorted(path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]


def extract_from_text(content: str, rel_target: str, is_gql_file: bool = False) -> tuple[list[dict[str, Any]], list[Finding]]:
    ops: list[dict[str, Any]] = []
    findings: list[Finding] = []
    blocks: list[tuple[int, str, bool]] = []

    if is_gql_file:
        blocks.append((1, content, True))
    else:
        for m in GQL_TEMPLATE_RE.finditer(content):
            ln = content.count("\n", 0, m.start()) + 1
            blocks.append((ln, m.group(1), False))
        for m in GQL_STRING_RE.finditer(content):
            ln = content.count("\n", 0, m.start()) + 1
            blocks.append((ln, m.group(1).replace("\\n", "\n"), False))

    seen_ops: set[tuple[str, str, int]] = set()
    for line_no, body, raw_gql in blocks:
        hm = OP_HEADER_RE.search(body)
        if not hm:
            continue
        op_type = hm.group(1).lower()
        op_name = hm.group(2) or "<anonymous>"
        key = (op_type, op_name, line_no)
        if key in seen_ops:
            continue
        seen_ops.add(key)

        depth = _brace_depth(body)
        aliases = len(ALIAS_RE.findall(body))
        has_interp = (not raw_gql) and ("${" in body)
        has_intro = ("__schema" in body or "__type" in body)

        ops.append(
            {
                "file": rel_target,
                "line": line_no,
                "type": op_type,
                "name": op_name,
                "depth": depth,
                "alias_count": aliases,
                "has_template_interpolation": has_interp,
                "uses_introspection": has_intro,
            }
        )

        loc = f"{rel_target}:{line_no}"
        if has_interp:
            findings.append(
                Finding(
                    rule_id="JSGQL-TEMPLATE-INTERPOLATION",
                    title=f"GraphQL {op_type} '{op_name}' uses JS '${{...}}' interpolation",
                    severity="high",
                    status="potential",
                    target=loc,
                    description="Interpolating values directly into GraphQL document strings instead of using variables risks query injection or unexpected alias/fragment smuggling.",
                    remediation="Pass dynamic values via GraphQL `$variables` rather than template string interpolation.",
                    cwe="CWE-943",
                    confidence="medium",
                    evidence={"operation": op_name, "type": op_type},
                    false_positive_notes="Fragment spreads `${MY_FRAGMENT}` are static if defined as constant gql documents.",
                )
            )
        if has_intro:
            findings.append(
                Finding(
                    rule_id="JSGQL-CLIENT-INTROSPECTION",
                    title=f"Client-embedded GraphQL introspection query '{op_name}'",
                    severity="low",
                    status="verified",
                    target=loc,
                    description="Production clients normally should not depend on __schema/__type introspection.",
                    remediation="Generate types at build time and disable introspection in production servers.",
                    cwe="CWE-200",
                    confidence="high",
                    evidence={"operation": op_name},
                )
            )
        if op_type == "mutation" and SENSITIVE_OP_RE.search(op_name):
            findings.append(
                Finding(
                    rule_id="JSGQL-SENSITIVE-MUTATION-REF",
                    title=f"Frontend references privileged mutation '{op_name}'",
                    severity="info",
                    status="informational",
                    target=loc,
                    description="Verify backend resolver enforces RBAC/ownership checks independently of frontend UI gating.",
                    remediation="Enforce server-side authorization inside mutation resolvers.",
                    cwe="CWE-862",
                    confidence="medium",
                    evidence={"operation": op_name},
                )
            )
        if depth >= 6:
            findings.append(
                Finding(
                    rule_id="JSGQL-DEEP-QUERY",
                    title=f"Deeply nested GraphQL {op_type} '{op_name}' (depth={depth})",
                    severity="low",
                    status="potential",
                    target=loc,
                    description="Deep client queries complicate server depth-limiting budgets.",
                    remediation="Flatten schema selection sets and enforce server-side depth/complexity caps.",
                    cwe="CWE-400",
                    confidence="high",
                    evidence={"operation": op_name, "depth": depth},
                )
            )

    return ops, findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    all_ops: list[dict[str, Any]] = []
    findings: list[Finding] = []
    errors: list[str] = []

    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            ops, f_list = extract_from_text(text, rel, is_gql_file=fpath.suffix.lower() in {".graphql", ".gql"})
            all_ops.extend(ops)
            findings.extend(f_list)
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
        metadata={
            "files_scanned": len(files),
            "operations_extracted": len(all_ops),
            "operations": all_ops,
        },
        limitations=["Regex extraction covers tagged templates and inline string operations; minified bundles may alter formatting."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract embedded GraphQL operations from JS/TS source files.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
        logger.error("Extraction failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
