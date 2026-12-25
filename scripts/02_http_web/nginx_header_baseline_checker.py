#!/usr/bin/env python3
"""Verify Nginx configs consistently apply recommended HTTP security response headers.

Catches a classic Nginx footgun: defining ANY `add_header` inside a `location` block
silently **drops all inherited `add_header` directives** from enclosing `server`/`http` blocks!
Also verifies presence of HSTS, CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options` /
`frame-ancestors`, `Referrer-Policy`, `always` flag on error responses, and `server_tokens off`.

Usage example:
    python3 scripts/02_http_web/nginx_header_baseline_checker.py --input nginx.conf --format json

Limitations & false-positive notes:
- Brace-structured parser handles single-file configs; `include` directives referencing external
  snippet files must be scanned together by pointing `--input` at the directory.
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

TOOL_NAME = "nginx_header_baseline_checker"
TOOL_VERSION = "0.1.0"

REQUIRED_HEADERS = {
    "strict-transport-security": ("high", "CWE-319"),
    "x-content-type-options": ("medium", "CWE-693"),
    "content-security-policy": ("medium", "CWE-693"),
    "referrer-policy": ("low", "CWE-200"),
}
ADD_HEADER_RE = re.compile(r"^\s*add_header\s+['\"]?([A-Za-z0-9-]+)['\"]?\s+(.+?)\s*;$", re.I)
SERVER_TOKENS_RE = re.compile(r"^\s*server_tokens\s+(on|off)\s*;", re.I)


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            return line[:i]
    return line


def audit_nginx_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    block_stack: list[dict[str, Any]] = [{"kind": "root", "name": "root", "line": 1, "headers": {}, "missing_always": []}]
    server_tokens_seen = False

    for line_no, raw in enumerate(content.splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue

        m_tok = SERVER_TOKENS_RE.match(line)
        if m_tok:
            server_tokens_seen = True
            if m_tok.group(1).lower() == "on":
                findings.append(Finding("NGX-HDR-SERVER-TOKENS-ON", "Nginx server_tokens is enabled", "low", "verified", f"{rel}:{line_no}", "Exposes Nginx version in Server header and error pages.", "Set `server_tokens off;` in http/server block.", "CWE-200", "high"))

        # Handle block opens
        if "{" in line:
            header_part = line.split("{", 1)[0].strip()
            kind = header_part.split()[0].lower() if header_part else "block"
            block_stack.append({"kind": kind, "name": header_part or kind, "line": line_no, "headers": {}, "missing_always": []})

        m_ah = ADD_HEADER_RE.match(line)
        if m_ah:
            hname = m_ah.group(1).lower()
            val = m_ah.group(2).strip()
            has_always = bool(re.search(r"\balways\s*$", val, re.I))
            block_stack[-1]["headers"][hname] = (val, line_no, has_always)
            if hname in REQUIRED_HEADERS and not has_always:
                block_stack[-1]["missing_always"].append((hname, line_no))

        # Handle block closes
        closes = line.count("}")
        for _ in range(closes):
            if len(block_stack) <= 1:
                break
            closed = block_stack.pop()
            parent = block_stack[-1]
            if closed["kind"] == "location" and closed["headers"] and parent["kind"] == "server":
                dropped = sorted(set(parent["headers"]) - set(closed["headers"]))
                dropped_sec = [h for h in dropped if h in REQUIRED_HEADERS or h in {"x-frame-options", "permissions-policy"}]
                if dropped_sec:
                    findings.append(
                        Finding(
                            rule_id="NGX-HDR-INHERITANCE-DROP",
                            title=f"location block drops parent security headers: {', '.join(dropped_sec)}",
                            severity="high",
                            status="verified",
                            target=f"{rel}:{closed['line']}",
                            description=(
                                f"In Nginx, defining any `add_header` inside `{closed['name']}` cancels ALL `add_header` "
                                "directives inherited from the enclosing `server` block."
                            ),
                            remediation="Include a shared security-headers snippet inside the location block or move headers to an inherited `headers-more` / proxy layer.",
                            cwe="CWE-693",
                            confidence="high",
                            evidence={"location": closed["name"], "dropped_headers": dropped_sec},
                        )
                    )
            if closed["kind"] == "server":
                present = set(closed["headers"]) | set(parent["headers"])
                for hname, (sev, cwe) in REQUIRED_HEADERS.items():
                    if hname not in present:
                        findings.append(
                            Finding(
                                rule_id="NGX-HDR-MISSING-BASELINE",
                                title=f"Server block missing '{hname}' add_header directive",
                                severity=sev,
                                status="potential",
                                target=f"{rel}:{closed['line']}",
                                description=f"No `add_header {hname}` directive found in server block or enclosing context.",
                                remediation=f"Add `add_header {hname} ... always;` (or include a shared baseline snippet).",
                                cwe=cwe,
                                confidence="medium",
                                false_positive_notes="May be supplied by an `include`d snippet or upstream CDN/app.",
                            )
                        )
                if "x-frame-options" not in present and "content-security-policy" not in present:
                    findings.append(Finding("NGX-HDR-NO-CLICKJACKING", "Server block lacks X-Frame-Options and CSP frame-ancestors", "medium", "potential", f"{rel}:{closed['line']}", "Pages may be frameable without clickjacking defenses.", "Set `X-Frame-Options DENY always;` or CSP `frame-ancestors 'none'`.", "CWE-1021", "medium"))
                for hname, ln in closed["missing_always"]:
                    findings.append(Finding("NGX-HDR-MISSING-ALWAYS", f"add_header '{hname}' omits 'always' parameter", "low", "verified", f"{rel}:{ln}", "Without `always`, Nginx omits security headers on 4xx/5xx error responses.", f"Append `always` to `add_header {hname} ... always;`.", "CWE-693", "high"))

    if not server_tokens_seen and "server {" in content.lower():
        findings.append(Finding("NGX-HDR-SERVER-TOKENS-DEFAULT", "server_tokens off; not explicitly configured", "low", "potential", rel, "Nginx defaults to `server_tokens on`, disclosing exact version strings.", "Set `server_tokens off;` inside `http` or `server` blocks.", "CWE-200", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if p.is_file() and (p.suffix.lower() in {".conf", ".nginx"} or "nginx" in p.name.lower())
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(audit_nginx_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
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
        metadata={"files_scanned": len(files)},
        limitations=["Does not expand external `include` files automatically; pass directory containing snippets."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check Nginx header baselines and add_header inheritance drops.")
    parser.add_argument("--input", required=True, help="Nginx config file or directory.")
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
