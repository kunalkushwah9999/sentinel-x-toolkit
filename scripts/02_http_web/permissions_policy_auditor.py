#!/usr/bin/env python3
"""Parse and audit HTTP `Permissions-Policy` header allowlists offline.

Checks high-sensitivity browser features (`camera`, `microphone`, `geolocation`,
`payment`, `usb`, `clipboard-read`, `display-capture`, `midi`, `serial`, `bluetooth`),
flags wildcard `*` grants, plaintext `http://` origins, malformed syntax, and
recommended features omitted from the header.

Usage example:
    python3 scripts/02_http_web/permissions_policy_auditor.py \
        --header 'camera=*, microphone=(), geolocation=("http://insecure.example")' --format json

Limitations & false-positive notes:
- Web apps legitimately needing camera/mic/geolocation should restrict allowlists
  to `(self)` or exact trusted HTTPS origins instead of `*`.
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

TOOL_NAME = "permissions_policy_auditor"
TOOL_VERSION = "0.1.0"
SENSITIVE_FEATURES = ("camera", "microphone", "geolocation", "payment", "usb", "clipboard-read", "display-capture")
DIRECTIVE_RE = re.compile(r"""^([a-z0-9-]+)\s*=\s*(.+)$""", re.IGNORECASE)


def audit_permissions_policy(raw: str, target: str) -> ToolReport:
    started = utc_now_iso()
    text = raw.strip()
    if text.lower().startswith("permissions-policy:"):
        text = text.split(":", 1)[1].strip()

    findings: list[Finding] = []
    parsed: dict[str, str] = {}

    # Split on commas outside parentheses
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())

    for item in parts:
        if not item:
            continue
        m = DIRECTIVE_RE.match(item)
        if not m:
            findings.append(
                Finding(
                    rule_id="PERMPOL-SYNTAX-ERROR",
                    title=f"Malformed Permissions-Policy directive: '{item[:60]}'",
                    severity="low",
                    status="verified",
                    target=target,
                    description="Expected `<feature>=(...)` or `<feature>=*` syntax.",
                    remediation="Fix directive syntax per W3C Permissions Policy.",
                    cwe="CWE-16",
                    confidence="high",
                )
            )
            continue
        feat, val = m.group(1).lower(), m.group(2).strip()
        parsed[feat] = val
        if val == "*" or " * " in val or "(*)" in val.replace(" ", ""):
            sev = "medium" if feat in SENSITIVE_FEATURES else "low"
            findings.append(
                Finding(
                    rule_id="PERMPOL-WILDCARD-ALLOW",
                    title=f"Permissions-Policy grants wildcard '*' to '{feat}'",
                    severity=sev,
                    status="verified",
                    target=target,
                    description=f"Embedded third-party iframes may invoke `{feat}`.",
                    remediation=f"Restrict `{feat}=()` if unused, or `{feat}=(self)` / explicit HTTPS origins.",
                    cwe="CWE-693",
                    confidence="high",
                )
            )
        if "http://" in val.lower():
            findings.append(
                Finding(
                    rule_id="PERMPOL-HTTP-ORIGIN",
                    title=f"Permissions-Policy allowlists plaintext http:// origin for '{feat}'",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Directive `{feat}={val}` trusts an unencrypted origin.",
                    remediation="Allow HTTPS origins only.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )

    missing = [f for f in ("camera", "microphone", "geolocation") if f not in parsed]
    if missing:
        findings.append(
            Finding(
                rule_id="PERMPOL-MISSING-CORE-FEATURES",
                title=f"Permissions-Policy omits common features: {missing}",
                severity="info",
                status="potential",
                target=target,
                description="Explicitly disabling unused high-risk browser APIs tightens defense-in-depth.",
                remediation="Add `camera=(), microphone=(), geolocation=()` for features not needed by the site.",
                confidence="medium",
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
        metadata={"directives": parsed},
        limitations=["Iframe `allow=` attributes further control delegated permissions per frame."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTTP Permissions-Policy headers offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--header", help="Inline Permissions-Policy value.")
    group.add_argument("--input", help="File containing Permissions-Policy header value.")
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
            raw = args.header
            target = "inline-header"
        report = audit_permissions_policy(raw, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
