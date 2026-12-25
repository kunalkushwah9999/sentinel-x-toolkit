#!/usr/bin/env python3
"""Detect active and passive mixed-content `http://` subresources in HTTPS HTML pages.

Usage example:
    python3 scripts/02_http_web/mixed_content_detector.py --input page.html --format json

Limitations & false-positive notes:
- Dynamic subresources loaded via JavaScript `fetch()` are not evaluated.
- Loopback URLs (`http://localhost`, `http://127.0.0.1`) are ignored by default
  unless `--include-localhost` is supplied.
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

TOOL_NAME = "mixed_content_detector"
TOOL_VERSION = "0.1.0"

ACTIVE_ATTRS = {"script": "src", "iframe": "src", "object": "data", "embed": "src", "link": "href"}
PASSIVE_ATTRS = {"img": "src", "audio": "src", "video": "src", "source": "src"}
CSS_URL_RE = re.compile(r"url\(\s*['\"]?(http://[^'\")\s]+)", re.IGNORECASE)
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class _MixedParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: list[tuple[int, str, str, str]] = []  # (line, tag, kind, url)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        ln, _ = self.getpos()
        if t in ACTIVE_ATTRS:
            if t == "link" and "stylesheet" not in amap.get("rel", "").lower() and "preload" not in amap.get("rel", "").lower():
                return
            val = amap.get(ACTIVE_ATTRS[t], "")
            if val.lower().startswith("http://"):
                self.refs.append((ln, t, "active", val))
        elif t in PASSIVE_ATTRS:
            val = amap.get(PASSIVE_ATTRS[t], "")
            if val.lower().startswith("http://"):
                self.refs.append((ln, t, "passive", val))
        style = amap.get("style", "")
        for m in CSS_URL_RE.finditer(style):
            self.refs.append((ln, t, "passive", m.group(1)))


def detect_mixed_content(html: str, target: str, *, include_localhost: bool = False) -> ToolReport:
    started = utc_now_iso()
    parser = _MixedParser()
    parser.feed(html)
    findings: list[Finding] = []
    active_cnt = 0
    passive_cnt = 0

    for ln, tag, kind, url in parser.refs:
        host = (urlparse(url).hostname or "").lower()
        if not include_localhost and host in LOOPBACK:
            continue
        if kind == "active":
            active_cnt += 1
            sev = "high"
            cwe = "CWE-319"
        else:
            passive_cnt += 1
            sev = "low"
            cwe = "CWE-311"
        findings.append(
            Finding(
                rule_id=f"MIXED-CONTENT-{kind.upper()}",
                title=f"{kind.capitalize()} mixed content in <{tag}>",
                severity=sev,
                status="verified",
                target=f"{target}:{ln}",
                description=f"Insecure subresource URL `{url}` loaded over plaintext HTTP.",
                remediation="Update the resource URL to `https://` and consider CSP `upgrade-insecure-requests`.",
                cwe=cwe,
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
        metadata={"active_count": active_cnt, "passive_count": passive_cnt},
        limitations=["Does not inspect external CSS files or runtime JS requests."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect mixed-content HTTP subresources in HTML files.")
    parser.add_argument("--input", required=True, help="HTML file path.")
    parser.add_argument("--include-localhost", action="store_true", help="Flag localhost/127.0.0.1 HTTP references too.")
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
        report = detect_mixed_content(
            path.read_text(encoding="utf-8", errors="ignore"),
            str(path),
            include_localhost=args.include_localhost,
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
