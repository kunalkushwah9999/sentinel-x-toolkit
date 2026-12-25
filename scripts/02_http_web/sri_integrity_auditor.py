#!/usr/bin/env python3
"""Audit HTML files for external scripts/stylesheets missing Subresource Integrity (SRI).

Usage example:
    python3 scripts/02_http_web/sri_integrity_auditor.py --input index.html --format json

Limitations & false-positive notes:
- Dynamic scripts injected by JavaScript loaders are not detected statically.
- External resources served without CORS headers cannot use SRI cleanly without
  provider support (`crossorigin="anonymous"`).
"""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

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

TOOL_NAME = "sri_integrity_auditor"
TOOL_VERSION = "0.1.0"
HASH_RE = re.compile(r"^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]+$")


class _AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.resources: list[dict[str, str | int | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_low = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        line, _ = self.getpos()
        if tag_low == "script" and attr_map.get("src"):
            self.resources.append(
                {
                    "tag": "script",
                    "url": attr_map["src"],
                    "integrity": attr_map.get("integrity"),
                    "crossorigin": attr_map.get("crossorigin"),
                    "line": line,
                }
            )
        elif tag_low == "link" and "stylesheet" in attr_map.get("rel", "").lower() and attr_map.get("href"):
            self.resources.append(
                {
                    "tag": "link",
                    "url": attr_map["href"],
                    "integrity": attr_map.get("integrity"),
                    "crossorigin": attr_map.get("crossorigin"),
                    "line": line,
                }
            )


def _is_external(url: str, own_host: str | None) -> bool:
    if url.startswith("//"):
        host = (urlparse("https:" + url).hostname or "").lower()
        return not own_host or host != own_host.lower()
    if url.lower().startswith(("http://", "https://")):
        host = (urlparse(url).hostname or "").lower()
        return not own_host or host != own_host.lower()
    return False


def audit_html(html: str, target: str, own_host: str | None = None) -> ToolReport:
    started = utc_now_iso()
    parser = _AssetParser()
    parser.feed(html)
    findings: list[Finding] = []
    external_count = 0

    for res in parser.resources:
        url = str(res["url"])
        if not _is_external(url, own_host):
            continue
        external_count += 1
        loc = f"{target}:{res['line']}"
        integrity = str(res["integrity"] or "").strip()
        crossorigin = res["crossorigin"]

        if url.lower().startswith("http://"):
            findings.append(
                Finding(
                    rule_id="SRI-INSECURE-EXTERNAL-URL",
                    title=f"External <{res['tag']}> loaded over plaintext HTTP",
                    severity="high",
                    status="verified",
                    target=loc,
                    description=f"Resource `{url}` uses HTTP, exposing content to network tampering.",
                    remediation="Switch to HTTPS and add a `sha384-` integrity hash.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )

        if not integrity:
            findings.append(
                Finding(
                    rule_id="SRI-MISSING-INTEGRITY",
                    title=f"External <{res['tag']}> missing Subresource Integrity attribute",
                    severity="medium" if res["tag"] == "script" else "low",
                    status="verified",
                    target=loc,
                    description=f"External resource `{url}` lacks `integrity=` hash verification.",
                    remediation="Pin the resource using `integrity=\"sha384-...\" crossorigin=\"anonymous\"` or self-host it.",
                    cwe="CWE-353",
                    confidence="high",
                    false_positive_notes="Dynamically updated CDN scripts (e.g., analytics loaders) cannot hold static SRI hashes.",
                )
            )
        else:
            tokens = integrity.split()
            if not all(HASH_RE.match(t) for t in tokens):
                findings.append(
                    Finding(
                        rule_id="SRI-INVALID-HASH-FORMAT",
                        title="Malformed SRI integrity hash syntax",
                        severity="medium",
                        status="verified",
                        target=loc,
                        description=f"Integrity attribute `{integrity}` does not match valid sha256/sha384/sha512 syntax.",
                        remediation="Regenerate the SRI hash with SHA-384.",
                        cwe="CWE-353",
                        confidence="high",
                    )
                )
            if crossorigin is None or crossorigin == "":
                findings.append(
                    Finding(
                        rule_id="SRI-MISSING-CROSSORIGIN",
                        title="SRI attribute used without crossorigin attribute",
                        severity="low",
                        status="verified",
                        target=loc,
                        description="Browsers require `crossorigin=\"anonymous\"` (or `use-credentials`) for cross-origin SRI checks.",
                        remediation="Add `crossorigin=\"anonymous\"` and ensure the CDN sends CORS headers.",
                        cwe="CWE-353",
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
        metadata={"total_resources": len(parser.resources), "external_resources": external_count},
        limitations=[
            "Static HTML inspection only; runtime-injected scripts are not evaluated.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check external HTML scripts/stylesheets for SRI hashes.")
    parser.add_argument("--input", required=True, help="HTML file path.")
    parser.add_argument("--own-host", help="Treat URLs matching this hostname as first-party.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("HTML file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_html(path.read_text(encoding="utf-8", errors="ignore"), str(path), own_host=args.own_host)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
