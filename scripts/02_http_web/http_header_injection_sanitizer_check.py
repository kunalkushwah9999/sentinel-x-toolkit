#!/usr/bin/env python3
"""Static scanner for CRLF / HTTP header-injection risks in code and reverse-proxy header configs.

Checks Python/JS/Java/Go/PHP/Nginx/Apache files for:
- Dynamic header assignment (`set_header`, `add_header`, `res.setHeader`, `response.headers[...]`,
  `header("Location: " + ...)` ) using unvalidated request inputs (`req.query`, `request.args`,
  `$_GET`, `$arg_`, `$http_`) without CR/LF stripping or URL allowlisting
- Literal `\r`/`\n` inside header configuration strings
- Nginx `add_header` / proxy_set_header interpolating raw `$request_uri` or `$arg_*` into sensitive headers
  (warning for header injection / cache poisoning)

Usage example:
    python3 scripts/02_http_web/http_header_injection_sanitizer_check.py \
        --input ./src --format json --fail-on-findings

Limitations & false-positive notes:
- Modern HTTP frameworks (Flask/Werkzeug, Express, Go `net/http`) reject CR/LF automatically in many
  APIs, but older libraries, raw sockets, and custom proxies may remain exposed (CWE-113).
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

TOOL_NAME = "http_header_injection_sanitizer_check"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".go", ".php", ".rb", ".conf", ".cfg", ".htaccess"}
MAX_FILE_BYTES = 1_500_000

HEADER_SINK_RE = re.compile(
    r"(?:\b(?:res|resp|response)\.(?:setHeader|set|append|writeHead|header)\s*\("
    r"|\bresponse\.headers\[[^\]]+\]\s*="
    r"|\bheaders\s*\[\s*['\"](?:location|set-cookie|content-disposition|x-[a-z-]+)['\"]\s*\]\s*="
    r"|\bheader\s*\(\s*['\"](?:Location|Set-Cookie|Content-Disposition|Refresh):"
    r"|\bHeader\(\)\.Set\s*\("
    r"|\badd_header\s+)",
    re.I,
)
UNTRUSTED_SRC_RE = re.compile(
    r"(?:req\.query|req\.params|req\.headers|req\.body|request\.args|request\.headers|request\.GET|"
    r"\$_GET|\$_POST|\$_REQUEST|\$arg_[A-Za-z0-9_]+|\$http_[A-Za-z0-9_]+|params\[|"
    r"r\.URL\.Query|r\.Header\.Get|getParameter\()",
    re.I,
)
SANITIZER_RE = re.compile(
    r"(?:replace\s*\([^)]*(?:\\r|\\n|\[\s*\\r\\n)|strip\s*\([^)]*\\r|splitlines|validate_header|sanitize_header|CRLF|is_safe_url|urlparse|secure_filename)",
    re.I,
)
NGINX_RAW_URI_HEADER_RE = re.compile(r"\b(?:add_header|proxy_set_header)\s+(?:Location|Set-Cookie|Content-Disposition|Access-Control-Allow-Origin)\s+[^;\n]*(?:\$arg_|\$http_origin\b|\$request_uri\b)", re.I)
LITERAL_CRLF_IN_HEADER_RE = re.compile(r"(?:add_header|setHeader|header\(|headers\[)[^\n]*(?:\\r\\n|\\r|\\n)")


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        p for p in sorted(path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name in {"nginx.conf", ".htaccess"})
    ]


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(("#", "//", "/*", "*"))


def scan_text(content: str, rel_target: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _is_comment(line):
            continue
        loc = f"{rel_target}:{line_no}"

        if NGINX_RAW_URI_HEADER_RE.search(line):
            findings.append(
                Finding(
                    rule_id="HDR-INJ-PROXY-DYNAMIC",
                    title="Proxy config interpolates raw request variable into sensitive header",
                    severity="high",
                    status="potential",
                    target=loc,
                    description="Interpolating `$arg_*`, `$http_origin`, or `$request_uri` directly into response headers risks header spoofing, CORS reflection, or injection.",
                    remediation="Validate values against an explicit `map` allowlist before emitting headers.",
                    cwe="CWE-113",
                    confidence="high",
                    evidence={"line": line_no, "snippet": line.strip()[:140]},
                )
            )
            continue

        if HEADER_SINK_RE.search(line) and UNTRUSTED_SRC_RE.search(line):
            ctx = "\n".join(lines[max(0, idx - 6):idx + 1])
            if not SANITIZER_RE.search(ctx):
                findings.append(
                    Finding(
                        rule_id="HDR-INJ-UNSANITIZED-INPUT",
                        title="Dynamic HTTP header value built from request input without CR/LF guard",
                        severity="medium",
                        status="potential",
                        target=loc,
                        description="Request-derived input flows into a response header setter without visible CR/LF stripping or allowlist check.",
                        remediation="Reject values containing `\\r` or `\\n` (or control chars < 0x20) and validate against an allowlist where applicable.",
                        cwe="CWE-113",
                        confidence="medium",
                        evidence={"line": line_no, "snippet": line.strip()[:140]},
                        false_positive_notes="Modern frameworks may enforce CR/LF rejection inside the underlying HTTP serializer.",
                    )
                )

        if LITERAL_CRLF_IN_HEADER_RE.search(line) and not SANITIZER_RE.search(line):
            findings.append(
                Finding(
                    rule_id="HDR-INJ-LITERAL-CRLF",
                    title="Literal CR/LF escape sequence detected inside header assignment",
                    severity="medium",
                    status="potential",
                    target=loc,
                    description="Embedded CR/LF characters inside header formatting may indicate manual response building vulnerable to response splitting.",
                    remediation="Use structured HTTP response header APIs instead of concatenating raw CRLF sequences.",
                    cwe="CWE-113",
                    confidence="medium",
                    evidence={"line": line_no},
                )
            )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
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
        limitations=["Intra-line/window heuristic only; confirm runtime framework CRLF rejection behavior."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check code/proxy configs for HTTP header injection / CRLF risks.")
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
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
