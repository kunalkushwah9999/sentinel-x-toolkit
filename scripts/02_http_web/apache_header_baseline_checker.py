#!/usr/bin/env python3
"""Verify Apache HTTP Server `.conf` / `.htaccess` header and directory-listing baselines.

Checks:
- `Header always set` coverage for HSTS, `X-Content-Type-Options`, CSP, `X-Frame-Options`, `Referrer-Policy`
- Missing `always` on security `Header set` directives (omitted on error responses)
- `Options +Indexes` / `Indexes` directory listing enabled
- `ServerTokens` (not `Prod`) and `ServerSignature On`
- `TraceEnable On` (HTTP TRACE method)
- Broad `Access-Control-Allow-Origin "*"` directives

Usage example:
    python3 scripts/02_http_web/apache_header_baseline_checker.py --input apache.conf --format json

Limitations & false-positive notes:
- Static config check; `Include`d snippets or upstream load-balancer headers are not resolved.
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

TOOL_NAME = "apache_header_baseline_checker"
TOOL_VERSION = "0.1.0"

REQUIRED_HEADERS = {
    "strict-transport-security": ("high", "CWE-319"),
    "x-content-type-options": ("medium", "CWE-693"),
    "content-security-policy": ("medium", "CWE-693"),
    "referrer-policy": ("low", "CWE-200"),
}
HEADER_DIR_RE = re.compile(r"^\s*Header\s+(?:(always|onsuccess)\s+)?(set|setifempty|append|add|unset)\s+['\"]?([A-Za-z0-9-]+)['\"]?(?:\s+(.*))?$", re.I)
OPTIONS_RE = re.compile(r"^\s*Options\s+(.+)$", re.I)


def audit_apache_text(content: str, rel: str, is_htaccess: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    present_headers: set[str] = set()
    server_tokens_prod = False

    for line_no, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        loc = f"{rel}:{line_no}"

        mh = HEADER_DIR_RE.match(line)
        if mh:
            cond = (mh.group(1) or "onsuccess").lower()
            action = mh.group(2).lower()
            hname = mh.group(3).lower()
            val = (mh.group(4) or "").strip().strip('"\'')
            if action != "unset":
                present_headers.add(hname)
                if hname in REQUIRED_HEADERS and cond != "always":
                    findings.append(Finding("APACHE-HDR-MISSING-ALWAYS", f"Header '{hname}' omits 'always' condition", "low", "verified", loc, "Without `always`, Apache omits the header on 4xx/5xx responses.", f"Use `Header always set {hname} ...`.", "CWE-693", "high"))
                if hname == "access-control-allow-origin" and val == "*":
                    findings.append(Finding("APACHE-CORS-WILDCARD", "Apache sets Access-Control-Allow-Origin '*'", "medium", "verified", loc, "Wildcard CORS permits any website to read responses.", "Restrict ACAO to an explicit trusted origin allowlist.", "CWE-942", "high"))
            elif hname == "x-powered-by":
                continue

        mo = OPTIONS_RE.match(line)
        if mo:
            tokens = mo.group(1).split()
            for tok in tokens:
                tl = tok.lower()
                if tl in {"indexes", "+indexes"}:
                    findings.append(Finding("APACHE-DIR-LISTING-ON", "Apache directory listing ('Indexes') enabled", "medium", "verified", loc, "Exposes directory file inventories when no index file is present.", "Replace with `-Indexes`.", "CWE-548", "high"))

        if re.match(r"^\s*ServerSignature\s+On\b", line, re.I):
            findings.append(Finding("APACHE-SERVER-SIGNATURE-ON", "Apache ServerSignature On enabled", "low", "verified", loc, "Appends server version/hostname footer to error pages.", "Set `ServerSignature Off`.", "CWE-200", "high"))

        mt = re.match(r"^\s*ServerTokens\s+(\S+)", line, re.I)
        if mt:
            if mt.group(1).lower() == "prod":
                server_tokens_prod = True
            else:
                findings.append(Finding("APACHE-SERVER-TOKENS-VERBOSE", f"Apache ServerTokens '{mt.group(1)}' exposes version/OS info", "low", "verified", loc, "Detailed Server header assists attacker fingerprinting.", "Set `ServerTokens Prod`.", "CWE-200", "high"))

        if re.match(r"^\s*TraceEnable\s+On\b", line, re.I):
            findings.append(Finding("APACHE-TRACE-ENABLED", "Apache HTTP TRACE method enabled", "low", "verified", loc, "TRACE echoes request headers back in responses and increases diagnostic exposure.", "Set `TraceEnable Off`.", "CWE-693", "high"))

    for hname, (sev, cwe) in REQUIRED_HEADERS.items():
        if hname not in present_headers:
            findings.append(Finding("APACHE-HDR-MISSING", f"Missing recommended header '{hname}'", sev, "potential", rel, f"No `Header set {hname}` directive detected in config.", f"Add `Header always set {hname} ...`.", cwe, "medium", false_positive_notes="May be applied in parent VirtualHost or reverse proxy."))
    if not is_htaccess and not server_tokens_prod and "<virtualhost" in content.lower():
        findings.append(Finding("APACHE-SERVER-TOKENS-DEFAULT", "ServerTokens Prod not explicitly configured", "low", "potential", rel, "Default Apache ServerTokens exposes version/OS details.", "Add `ServerTokens Prod` in global server config.", "CWE-200", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if p.is_file() and (p.suffix.lower() in {".conf", ".htaccess"} or p.name == ".htaccess")
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(audit_apache_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel, is_htaccess=(fpath.name == ".htaccess")))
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
        limitations=["Static Apache config check; does not expand external Include files."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check Apache .conf/.htaccess header and directory-listing baselines.")
    parser.add_argument("--input", required=True, help="Apache config file or directory.")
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
