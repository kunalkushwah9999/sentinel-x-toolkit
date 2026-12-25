#!/usr/bin/env python3
"""Static multi-language auditor for Server-Side Request Forgery (SSRF) fetch sinks (CWE-918).

Uses Python AST for `.py` files and comment-aware checks for JS/TS/Go/Java to flag outbound
HTTP client calls (`requests.get/post`, `httpx.get/post`, `urllib.request.urlopen`, `fetch`,
`axios.get/post`, `http.Get`) taking non-constant/request-derived URLs without visible:
- Scheme/host allowlist validation
- Resolved IP safety checks (`is_global`, `is_private`, `is_loopback`, `is_link_local`)
- Redirect disabling (`allow_redirects=False` / `follow_redirects=False` / `redirect: 'manual'`)

Usage example:
    python3 scripts/13_web_api_elite/ssrf_fetch_sink_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Intra-procedural analysis cannot see egress firewalls, proxy ACLs, or cross-module URL validators.
- Zero SSRF callback payloads are generated or sent.
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "ssrf_fetch_sink_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".java"}

PY_SINKS = {"requests.get", "requests.post", "requests.put", "requests.request", "httpx.get", "httpx.post", "httpx.request", "urllib.request.urlopen", "urlopen"}
GUARD_RE = re.compile(r"\b(?:allowed_hosts|allowlist|is_global|is_private|is_loopback|is_link_local|validate_url|safe_fetch|blocked_net)\b", re.I)
JS_GO_RE = re.compile(r"\b(?:fetch|axios(?:\.get|\.post)?|got|http\.Get|http\.NewRequest)\s*\(\s*(?!['\"])")


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        cur: ast.expr = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _scan_python(content: str, rel: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fn_src = ast.unparse(fn) if hasattr(ast, "unparse") else ""
        has_guard = bool(GUARD_RE.search(fn_src))
        if has_guard:
            continue
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            cname = _call_name(node)
            if cname not in PY_SINKS or not node.args:
                continue
            arg0 = node.args[0]
            if isinstance(arg0, ast.Constant):
                continue
            redir_safe = any(kw.arg in {"allow_redirects", "follow_redirects"} and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords)
            findings.append(
                Finding(
                    rule_id="SSRF-PY-UNVALIDATED-FETCH",
                    title=f"Outbound call '{cname}()' takes dynamic URL without visible SSRF guard",
                    severity="high" if not redir_safe else "medium",
                    status="potential",
                    target=f"{rel}:{node.lineno}",
                    description=f"`{cname}()` inside `{fn.name}` receives a non-constant URL without visible allowlist or private/link-local IP checks (CWE-918).",
                    remediation="Enforce strict https-only scheme and host allowlist, resolve DNS and block non-global/RFC1918/loopback/169.254.0.0/16 IPs, and set `allow_redirects=False`.",
                    cwe="CWE-918",
                    confidence="medium",
                    evidence={"sink": cname, "function": fn.name, "redirects_disabled": redir_safe},
                    false_positive_notes="Safe if URL originates from trusted server config or is validated in an upstream helper.",
                )
            )
    return findings


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    if suffix == ".py":
        return _scan_python(content, rel)
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        if JS_GO_RE.search(line):
            ctx = "\n".join(lines[max(0, idx - 8):idx + 3])
            if not GUARD_RE.search(ctx):
                findings.append(Finding("SSRF-DYNAMIC-FETCH-REVIEW", "Dynamic outbound HTTP fetch without visible URL/IP allowlist", "medium", "potential", f"{rel}:{idx + 1}", "Review whether destination URL can be influenced by user input (CWE-918).", "Validate scheme/host allowlist, block private/link-local IPs after DNS resolution, and disable auto-redirects.", "CWE-918", "low", evidence={"line": idx + 1}))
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
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static sink review only; emits zero network requests or SSRF payloads."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for SSRF outbound HTTP fetch sinks (CWE-918).")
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
