#!/usr/bin/env python3
"""Parse and analyze Content-Security-Policy (CSP) headers offline.

Usage example:
    python3 scripts/02_http_web/csp_policy_analyzer.py \
        --policy "default-src 'self'; script-src 'self' 'unsafe-inline'" --format json

Limitations & false-positive notes:
- Static policy inspection does not evaluate whether pages contain DOM sinks,
  JSONP endpoints on allowlisted CDNs, or user-controlled script gadgets.
- `'unsafe-inline'` in `script-src` is ignored by modern browsers when a valid
  nonce or hash is present in the same directive; this script detects that case.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "csp_policy_analyzer"
TOOL_VERSION = "0.1.0"


def parse_csp(raw_policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for chunk in raw_policy.split(";"):
        part = chunk.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = tokens[1:]
        # Per CSP spec, first occurrence of a duplicate directive wins.
        if name not in directives:
            directives[name] = values
    return directives


def _has_nonce_or_hash(sources: list[str]) -> bool:
    return any(
        s.lower().startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        for s in sources
    )


def analyze_csp(raw_policy: str, *, report_only: bool = False, target: str = "inline-policy") -> ToolReport:
    started = utc_now_iso()
    directives = parse_csp(raw_policy)
    findings: list[Finding] = []

    if not directives:
        raise ValueError("CSP policy is empty after parsing.")

    if report_only:
        findings.append(
            Finding(
                rule_id="CSP-REPORT-ONLY",
                title="CSP is configured in report-only mode",
                severity="medium",
                status="verified",
                target=target,
                description="Content-Security-Policy-Report-Only logs violations without blocking them.",
                remediation="After monitoring violations, enforce the finalized policy using `Content-Security-Policy`.",
                cwe="CWE-693",
                confidence="high",
            )
        )

    default_src = directives.get("default-src")
    script_src = directives.get("script-src", default_src)
    object_src = directives.get("object-src", default_src)

    if default_src is None and "script-src" not in directives:
        findings.append(
            Finding(
                rule_id="CSP-NO-SCRIPT-FALLBACK",
                title="Neither default-src nor script-src is defined",
                severity="high",
                status="verified",
                target=target,
                description="No directive restricts JavaScript execution origins.",
                remediation="Define `default-src 'none'` or `'self'` plus an explicit nonce/hash-based `script-src`.",
                cwe="CWE-693",
                confidence="high",
            )
        )

    if script_src is not None:
        lowered = [s.lower() for s in script_src]
        has_nh = _has_nonce_or_hash(lowered)
        has_strict_dyn = "'strict-dynamic'" in lowered

        if "'unsafe-inline'" in lowered and not has_nh:
            findings.append(
                Finding(
                    rule_id="CSP-SCRIPT-UNSAFE-INLINE",
                    title="script-src permits 'unsafe-inline' without nonce or hash",
                    severity="high",
                    status="verified",
                    target=target,
                    description="Inline scripts and event handlers are allowed, weakening XSS defense-in-depth.",
                    remediation="Replace `'unsafe-inline'` with per-request cryptographic nonces or SRI hashes.",
                    cwe="CWE-79",
                    confidence="high",
                    evidence={"script_src": script_src},
                )
            )
        if "'unsafe-eval'" in lowered:
            findings.append(
                Finding(
                    rule_id="CSP-SCRIPT-UNSAFE-EVAL",
                    title="script-src permits 'unsafe-eval'",
                    severity="medium",
                    status="verified",
                    target=target,
                    description="Dynamic string evaluation (e.g., eval/Function) is permitted by CSP.",
                    remediation="Remove `'unsafe-eval'` and refactor code that relies on dynamic evaluation.",
                    cwe="CWE-95",
                    confidence="high",
                    evidence={"script_src": script_src},
                    false_positive_notes="Some legacy frameworks or templating engines require it until upgraded.",
                )
            )
        if ("*" in lowered or "https:" in lowered or "http:" in lowered) and not has_strict_dyn:
            findings.append(
                Finding(
                    rule_id="CSP-SCRIPT-BROAD-WILDCARD",
                    title="script-src allows wildcard or scheme-wide script sources",
                    severity="high",
                    status="verified",
                    target=target,
                    description=f"Overly broad source expression detected in script-src: {script_src}.",
                    remediation="Restrict script-src to explicit trusted origins or adopt `'strict-dynamic'` with nonces.",
                    cwe="CWE-693",
                    confidence="high",
                    evidence={"script_src": script_src},
                )
            )
        if "data:" in lowered or "blob:" in lowered:
            findings.append(
                Finding(
                    rule_id="CSP-SCRIPT-DATA-OR-BLOB",
                    title="script-src allows data: or blob: URI schemes",
                    severity="medium",
                    status="potential",
                    target=target,
                    description="Allowing data: or blob: in script-src expands script injection pathways.",
                    remediation="Remove `data:`/`blob:` from script-src unless strictly required by a vetted worker.",
                    cwe="CWE-79",
                    confidence="medium",
                    evidence={"script_src": script_src},
                )
            )

    if object_src is None or "'none'" not in [s.lower() for s in object_src]:
        findings.append(
            Finding(
                rule_id="CSP-OBJECT-SRC-PERMISSIVE",
                title="object-src is not set to 'none'",
                severity="low",
                status="verified",
                target=target,
                description="Plugin/object content is not explicitly blocked via `object-src 'none'`.",
                remediation="Add `object-src 'none'` to the CSP.",
                cwe="CWE-693",
                confidence="high",
            )
        )

    if "base-uri" not in directives:
        findings.append(
            Finding(
                rule_id="CSP-BASE-URI-MISSING",
                title="Missing base-uri directive",
                severity="low",
                status="verified",
                target=target,
                description="Without `base-uri`, injected `<base>` tags may alter relative script/resource URLs.",
                remediation="Add `base-uri 'self'` or `base-uri 'none'`.",
                cwe="CWE-693",
                confidence="high",
            )
        )

    if "frame-ancestors" not in directives:
        findings.append(
            Finding(
                rule_id="CSP-FRAME-ANCESTORS-MISSING",
                title="Missing frame-ancestors directive",
                severity="low",
                status="potential",
                target=target,
                description="CSP does not declare framing restrictions.",
                remediation="Add `frame-ancestors 'none'` (or explicit trusted origins).",
                cwe="CWE-1021",
                confidence="medium",
                false_positive_notes="Sites may mitigate clickjacking using `X-Frame-Options` separately.",
            )
        )

    for dir_name, values in directives.items():
        if any(v.lower().startswith("http://") for v in values):
            findings.append(
                Finding(
                    rule_id="CSP-INSECURE-HTTP-SOURCE",
                    title=f"Plaintext http:// origin allowlisted in {dir_name}",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Directive `{dir_name}` allows insecure HTTP source(s): {[v for v in values if v.lower().startswith('http://')]}.",
                    remediation="Use HTTPS origins only.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "report_only": report_only,
            "directive_count": len(directives),
            "directives": directives,
        },
        limitations=[
            "Does not check allowlisted CDN domains for hosted JSONP/Angular gadgets.",
            "Static analysis assumes browsers follow CSP Level 3 semantics.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze Content-Security-Policy headers offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--policy", help="Inline CSP header value.")
    group.add_argument("--input", help="File containing a CSP header value.")
    parser.add_argument("--report-only", action="store_true", help="Mark policy as Report-Only.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            raw = path.read_text(encoding="utf-8").strip()
            target = str(path)
        else:
            raw = args.policy.strip()
            target = "inline-policy"
        report = analyze_csp(raw, report_only=args.report_only, target=target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid CSP input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
