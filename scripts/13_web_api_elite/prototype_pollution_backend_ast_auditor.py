#!/usr/bin/env python3
"""Static Node.js/TS backend prototype-pollution auditor (CWE-1321).

Flags dangerous object-merge & dynamic-path assignment sinks in Express/Node services:
- `_.merge(`, `_.defaultsDeep(`, `_.set(`, `deepmerge(`, `extend(true,` invoked with `req.body`/`req.query`
- `qs.parse(..., { allowPrototypes: true })`
- Recursive `for...in` merge or `target[k] = source[k]` lacking `__proto__`/`constructor`/`prototype` guards

Usage example:
    python3 scripts/13_web_api_elite/prototype_pollution_backend_ast_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; modern patched lodash versions mitigate some helpers on literal paths.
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

TOOL_NAME = "prototype_pollution_backend_ast_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs"}

PROTO_GUARD_RE = re.compile(r"(?:__proto__|constructor|prototype|Object\.create\s*\(\s*null\s*\)|hasOwnProperty|Object\.hasOwn)")
MERGE_REQ_RE = re.compile(r"""(?:_\.(?:merge|defaultsDeep|set)|deepmerge|extend\s*\(\s*true)\s*\([^;\n]*req\.(?:body|query|params)""")
QS_PROTO_RE = re.compile(r"""allowPrototypes\s*:\s*true""", re.I)
DYN_ASSIGN_RE = re.compile(r"""\b(?:target|dst|obj|config)\s*\[[^\]]+\]\s*\[[^\]]+\]\s*=\s*(?:val|value|req\.)""")


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    has_guard = bool(PROTO_GUARD_RE.search(content))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if QS_PROTO_RE.search(line):
            findings.append(Finding("PROTO-QS-ALLOW-PROTOTYPES", "qs.parse explicitly enables allowPrototypes: true", "high", "potential", loc, "Permitting prototype keys during query parsing introduces prototype-pollution risk (CWE-1321).", "Keep `allowPrototypes: false` (default).", "CWE-1321", "high"))
        if MERGE_REQ_RE.search(line) and not has_guard:
            findings.append(Finding("PROTO-MERGE-REQ-INPUT", "Deep merge/set helper consumes req.body/query without __proto__ guard", "high", "potential", loc, "Unfiltered deep merge of untrusted JSON risks prototype pollution (CWE-1321).", "Validate with strict schema allowlists or reject `__proto__`, `constructor`, and `prototype` keys.", "CWE-1321", "medium"))
        if DYN_ASSIGN_RE.search(line) and not has_guard:
            findings.append(Finding("PROTO-DYNAMIC-NESTED-ASSIGN", "Dynamic nested bracket assignment lacks __proto__/constructor guard", "medium", "potential", loc, "Nested dynamic key assignment without blocklist enables prototype pollution.", "Use `Map` or block `__proto__`, `constructor`, and `prototype` keys explicitly.", "CWE-1321", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static Node.js source check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Node.js/TS backend prototype-pollution auditor.")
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
