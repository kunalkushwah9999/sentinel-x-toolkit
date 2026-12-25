#!/usr/bin/env python3
"""Static source auditor for NoSQL injection risk patterns (MongoDB / Mongoose, CWE-943).

Zero exploit payloads — detects unsafe query-building patterns:
- `$where` operator usage (JavaScript execution inside MongoDB)
- Passing raw `req.body` / `req.query` / `request.json` directly into `.find()`, `.findOne()`,
  `.updateOne()`, `.deleteOne()`, `.aggregate()` without schema validation/type coercion
- Dynamic `$regex` built from request input (NoSQL regex injection / ReDoS risk)
- Disabled Mongoose sanitization (`sanitizeFilter: false`)

Usage example:
    python3 scripts/13_web_api_elite/nosql_query_sink_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics cannot see upstream Zod/Joi/express-mongo-sanitize middleware validating types.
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

TOOL_NAME = "nosql_query_sink_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("NOSQL-MONGO-WHERE", "critical", re.compile(r"['\"]?\$where['\"]?\s*:"), "MongoDB $where operator detected", "Remove $where; rewrite queries with typed MongoDB operators and strict schema validation."),
    ("NOSQL-RAW-REQ-QUERY", "high", re.compile(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|aggregate)\s*\(\s*(?:req\.body|req\.query|request\.json|request\.args)\b"), "Raw request object passed directly into NoSQL query", "Validate fields strictly (e.g., Zod/Pydantic expecting scalar strings) and reject `$`-prefixed keys."),
    ("NOSQL-UNSANITIZED-FIELD-EQ", "medium", re.compile(r"\.(?:find|findOne|deleteOne|updateOne)\s*\(\s*\{[^}]*:\s*(?:req\.body\.|req\.query\.|request\.args\.get)"), "Request-derived value passed into NoSQL filter object", "Enforce `String(...)` / schema type validation so object operators cannot be injected."),
    ("NOSQL-DYNAMIC-REGEX", "medium", re.compile(r"['\"]?\$regex['\"]?\s*:\s*(?:req\.|request\.|new\s+RegExp)"), "Dynamic $regex operator consumes request/regex input", "Escape regex metacharacters and bound input length to prevent query manipulation or ReDoS."),
    ("NOSQL-SANITIZE-DISABLED", "high", re.compile(r"sanitizeFilter\s*[:=]\s*false\b"), "Mongoose sanitizeFilter explicitly disabled", "Keep `sanitizeFilter: true` enabled globally."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*", "#")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        status="potential",
                        target=f"{rel}:{line_no}",
                        description=f"NoSQL query construction pattern '{rule_id}' warrants review (CWE-943).",
                        remediation=rem,
                        cwe="CWE-943",
                        confidence="high" if rule_id in {"NOSQL-MONGO-WHERE", "NOSQL-RAW-REQ-QUERY", "NOSQL-SANITIZE-DISABLED"} else "medium",
                        evidence={"line": line_no},
                        false_positive_notes="Safe if upstream schema validator enforces strict scalar types and strips `$`-prefixed keys.",
                    )
                )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static pattern check only; emits zero NoSQL injection payloads."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for MongoDB/Mongoose NoSQL injection patterns.")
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
