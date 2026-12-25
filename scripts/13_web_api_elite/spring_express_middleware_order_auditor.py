#!/usr/bin/env python3
"""Static Express / Fastify / Spring middleware ordering & hardening auditor (CWE-284 / CWE-693).

Detects subtle web-framework wiring bugs that bypass otherwise-good security middleware:
- Express routes (`app.get`/`app.post`/etc.) registered *before* `app.use(helmet|cors|auth|rateLimit|csurf)`
- `express.static(...)` exposing dotfiles (`dotfiles: 'allow'`) or serving `.` / root
- `app.set('trust proxy', true)` (unbounded proxy trust enables `X-Forwarded-For` IP spoofing!)
- Missing `helmet()` or `x-powered-by` disable in Express bootstrap files
- Spring Security `.csrf().disable()` / `.authorizeRequests().anyRequest().permitAll()`

Usage example:
    python3 scripts/13_web_api_elite/spring_express_middleware_order_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Single-file ordering check; sub-routers wired in separate files should be audited manually.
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

TOOL_NAME = "spring_express_middleware_order_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs", ".java", ".kt"}

EXPRESS_APP_RE = re.compile(r"\bexpress\s*\(\s*\)")
ROUTE_REG_RE = re.compile(r"\bapp\.(?:get|post|put|patch|delete|all)\s*\(\s*['\"]/")
SEC_MW_RE = re.compile(r"\bapp\.use\s*\([^;\n]*(?:helmet|cors|rateLimit|auth|verifyToken|requireAuth|csrf|csurf)", re.I)
TRUST_PROXY_TRUE_RE = re.compile(r"""app\.set\s*\(\s*['"]trust proxy['"]\s*,\s*true\s*\)""", re.I)
STATIC_DOTFILES_RE = re.compile(r"""dotfiles\s*:\s*['"]allow['"]""", re.I)
STATIC_ROOT_RE = re.compile(r"""express\.static\s*\(\s*['"]\.['"]\s*\)""")
SPRING_CSRF_OFF_RE = re.compile(r"""\.csrf\s*\(\s*(?:\)\s*\.disable\s*\(|[^)]*disable\s*\()""")
SPRING_PERMIT_ALL_RE = re.compile(r"""\.anyRequest\s*\(\s*\)\s*\.permitAll\s*\(\s*\)""")


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    if suffix in {".js", ".ts", ".mjs", ".cjs"}:
        first_route_line: int | None = None
        for idx, line in enumerate(lines, 1):
            if line.lstrip().startswith(("//", "/*", "*")):
                continue
            if first_route_line is None and ROUTE_REG_RE.search(line):
                first_route_line = idx
            if first_route_line is not None and idx > first_route_line and SEC_MW_RE.search(line):
                findings.append(Finding("MW-ORDER-ROUTE-BEFORE-SECURITY", f"Security middleware on line {idx} registered after route on line {first_route_line}", "high", "potential", f"{rel}:{idx}", "Express executes middleware in registration order; earlier routes bypass helmet/auth/CORS/rate limits.", "Register security headers, CORS, rate-limiting, and auth middleware BEFORE route handlers.", "CWE-284", "high"))
            if TRUST_PROXY_TRUE_RE.search(line):
                findings.append(Finding("MW-TRUST-PROXY-UNBOUNDED", "Express 'trust proxy' set to boolean true", "medium", "potential", f"{rel}:{idx}", "Trusting all proxy hops permits clients to spoof `X-Forwarded-For` and bypass IP-based rate limits.", "Set `trust proxy` to the exact hop count (e.g., `1`) or explicit proxy CIDR list.", "CWE-290", "high"))
            if STATIC_DOTFILES_RE.search(line):
                findings.append(Finding("MW-STATIC-DOTFILES-ALLOW", "express.static allows serving dotfiles (dotfiles: 'allow')", "high", "potential", f"{rel}:{idx}", "Serving dotfiles can expose `.env`, `.git`, or config files.", "Set `dotfiles: 'deny'` or `'ignore'`.", "CWE-538", "high"))
            if STATIC_ROOT_RE.search(line):
                findings.append(Finding("MW-STATIC-ROOT-DIR", "express.static('.') exposes repository root directory", "critical", "potential", f"{rel}:{idx}", "Serving `.` can disclose source code, manifests, and secrets.", "Serve only a dedicated compiled `public/` directory.", "CWE-552", "high"))
        if EXPRESS_APP_RE.search(content) and not re.search(r"\bhelmet\s*\(", content, re.I):
            findings.append(Finding("MW-EXPRESS-NO-HELMET", "Express bootstrap file lacks helmet() security headers middleware", "low", "potential", rel, "Default Express responses leak `X-Powered-By` and omit core browser security headers.", "Enable `app.use(helmet())` before registering routes.", "CWE-693", "medium"))
    else:
        for idx, line in enumerate(lines, 1):
            if line.lstrip().startswith(("//", "/*", "*")):
                continue
            if SPRING_CSRF_OFF_RE.search(line):
                findings.append(Finding("SPRING-CSRF-DISABLED", "Spring Security CSRF protection explicitly disabled", "medium", "potential", f"{rel}:{idx}", "Disabling CSRF is unsafe for cookie-authenticated endpoints (confirm strictly stateless Bearer APIs).", "Re-enable CSRF for browser session apps or document stateless token-only justification.", "CWE-352", "medium"))
            if SPRING_PERMIT_ALL_RE.search(line):
                findings.append(Finding("SPRING-ANYREQUEST-PERMITALL", "Spring Security configures anyRequest().permitAll()", "high", "potential", f"{rel}:{idx}", "Fail-open default authorization permits unauthenticated access to newly added routes.", "Default to `.anyRequest().authenticated()` and allowlist only explicit public paths.", "CWE-862", "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Single-file middleware ordering review; modular router imports should be verified manually."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Express/Spring middleware ordering and hardening auditor.")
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
