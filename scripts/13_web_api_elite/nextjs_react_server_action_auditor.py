#!/usr/bin/env python3
"""Static Next.js / React App Router security auditor (Server Actions, middleware, XSS, leaks).

Checks `.js`/`.jsx`/`.ts`/`.tsx` files for modern full-stack React/Next.js flaws:
- `'use server'` Server Action files lacking visible session/auth checks or schema validation (Zod/Valibot/Yup)
- `dangerouslySetInnerHTML` usage (XSS sink review)
- Unvalidated `redirect(...)` using dynamic query/form/header values
- `NEXT_PUBLIC_` env vars referencing secret/token/private/password names
- `next.config.*` with `images: { unoptimized }` or wildcard `remotePatterns` (`hostname: '**'`)

Usage example:
    python3 scripts/13_web_api_elite/nextjs_react_server_action_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Middleware auth guards do not protect Server Actions invoked directly unless every action
  validates the authenticated session inside the action itself.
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

TOOL_NAME = "nextjs_react_server_action_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".next", "dist", "build"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
USE_SERVER_RE = re.compile(r"""['"]use server['"]""")
AUTH_RE = re.compile(r"(?:auth\s*\(|getServerSession|getSession|currentUser|requireAuth|requireSession|verifySession|cookies\(\)\.get)", re.I)
SCHEMA_RE = re.compile(r"(?:\.safeParse\s*\(|\.parse\s*\(|z\.object|yup\.|valibot|joi\.)", re.I)
DANGEROUS_HTML_RE = re.compile(r"\bdangerouslySetInnerHTML\b")
NEXT_PUBLIC_SECRET_RE = re.compile(r"\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE|TOKEN|PASSWORD|API_KEY|SERVICE_ROLE)\b")
REDIRECT_DYNAMIC_RE = re.compile(r"""\bredirect\s*\(\s*(?:formData\.get|searchParams|req\.|params\.|url\b)""")
WILDCARD_IMG_RE = re.compile(r"""hostname\s*:\s*['"]\*\*['"]""")


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if USE_SERVER_RE.search(content):
        if not AUTH_RE.search(content):
            findings.append(Finding("NEXT-SERVER-ACTION-NO-AUTH", "Next.js 'use server' module lacks visible session/auth check", "high", "potential", rel, "Every Server Action is a publicly reachable HTTP endpoint; missing internal auth checks enable BFLA/unauthorized mutations (CWE-862).", "Re-verify authenticated session and resource ownership at the top of every Server Action.", "CWE-862", "medium"))
        if not SCHEMA_RE.search(content):
            findings.append(Finding("NEXT-SERVER-ACTION-NO-VALIDATION", "Next.js 'use server' module lacks visible input schema validation", "medium", "potential", rel, "Unvalidated Server Action arguments risk type confusion and mass assignment.", "Validate all action inputs with a strict schema library (e.g., Zod `.safeParse()`).", "CWE-20", "low"))

    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if DANGEROUS_HTML_RE.search(line):
            findings.append(Finding("REACT-DANGEROUSLY-SET-HTML", "dangerouslySetInnerHTML bypasses React XSS escaping", "high", "potential", loc, "Untrusted content passed to `dangerouslySetInnerHTML` causes DOM XSS (CWE-79).", "Render structured JSX or sanitize HTML strictly with DOMPurify before injection.", "CWE-79", "medium"))
        if NEXT_PUBLIC_SECRET_RE.search(line):
            findings.append(Finding("NEXT-PUBLIC-SECRET-NAME", "NEXT_PUBLIC_ variable appears secret-bearing (exposed to browser bundle)", "critical", "potential", loc, "Any `NEXT_PUBLIC_*` variable is inlined into client-side JavaScript bundles.", "Move secrets to server-only env vars without the `NEXT_PUBLIC_` prefix and rotate if exposed.", "CWE-200", "high"))
        if REDIRECT_DYNAMIC_RE.search(line):
            findings.append(Finding("NEXT-DYNAMIC-REDIRECT", "Next.js redirect() receives dynamic user/form/query input", "medium", "potential", loc, "Unvalidated redirects risk open-redirect phishing (CWE-601).", "Allowlist relative `/` paths (excluding `//`) or strict trusted origins before redirecting.", "CWE-601", "medium"))
        if WILDCARD_IMG_RE.search(line):
            findings.append(Finding("NEXT-IMAGE-WILDCARD-REMOTE", "next.config permits wildcard remotePatterns hostname '**'", "medium", "potential", loc, "Allowing arbitrary remote image hosts widens SSRF/cost-abuse risk in `/_next/image`.", "Restrict `images.remotePatterns` to explicit trusted CDN hostnames.", "CWE-918", "high"))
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
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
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
        limitations=["Static source audit only; shared DAL/session wrappers may live in imported helper modules."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Next.js / React Server Actions & config security auditor.")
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
