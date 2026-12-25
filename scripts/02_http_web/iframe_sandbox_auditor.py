#!/usr/bin/env python3
"""Audit HTML `<iframe>` elements for missing/unsafe `sandbox` and permissions (`html.parser`).

Flags:
- `<iframe>` omitting `sandbox`.
- Dangerous `sandbox="allow-scripts allow-same-origin"` combination (allows the
  framed same-origin document to remove its own sandbox attribute!).
- Plaintext `http://` iframe `src`.
- Broad `allow="camera; microphone; ..."` permissions or `allow="*"`.

Usage example:
    python3 scripts/02_http_web/iframe_sandbox_auditor.py --input page.html --format json

Limitations & false-positive notes:
- Trusted same-origin payment/SSO embeds sometimes require `allow-scripts` with
  `allow-same-origin`; review origin trust carefully.
"""

from __future__ import annotations

import argparse
import sys
from html.parser import HTMLParser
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

TOOL_NAME = "iframe_sandbox_auditor"
TOOL_VERSION = "0.1.0"


class _IframeParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.frames: list[tuple[int, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "iframe":
            ln, _ = self.getpos()
            self.frames.append((ln, {k.lower(): v for k, v in attrs}))


def audit_iframes(html: str, target: str) -> ToolReport:
    started = utc_now_iso()
    parser = _IframeParser()
    parser.feed(html)
    findings: list[Finding] = []

    for ln, attrs in parser.frames:
        loc = f"{target}:{ln}"
        src = attrs.get("src") or ""
        if src.lower().startswith("http://"):
            findings.append(Finding("IFRAME-HTTP-SRC", "iframe loads plaintext http:// source", "high", "verified", loc, f"Source `{src}` lacks TLS.", "Use `https://` for embedded frames.", "CWE-319", "high"))
        if "sandbox" not in attrs:
            findings.append(Finding("IFRAME-MISSING-SANDBOX", "iframe omits `sandbox` attribute", "medium", "potential", loc, f"Frame `{src[:80] or '<srcdoc>'}` runs without iframe sandboxing.", "Add `sandbox=\"...\"` with only the minimal flags needed.", "CWE-693", "medium"))
        else:
            tokens = set((attrs["sandbox"] or "").lower().split())
            if "allow-scripts" in tokens and "allow-same-origin" in tokens:
                findings.append(Finding("IFRAME-SANDBOX-ESCAPE-COMBO", "iframe combines allow-scripts and allow-same-origin", "high", "potential", loc, "Combining both flags lets framed content remove its own sandbox attribute on same-origin frames.", "Avoid combining `allow-scripts` with `allow-same-origin`, or host untrusted content on an isolated origin.", "CWE-693", "high"))
            if "allow-top-navigation" in tokens and "allow-top-navigation-by-user-activation" not in tokens:
                findings.append(Finding("IFRAME-TOP-NAV", "iframe permits unprompted allow-top-navigation", "low", "verified", loc, "Framed content can redirect the top-level window without user gesture.", "Prefer `allow-top-navigation-by-user-activation` or omit it.", "CWE-601", "high"))
        allow = (attrs.get("allow") or "").lower()
        if allow and ("*" in allow or any(f in allow for f in ("camera", "microphone", "geolocation", "clipboard-read"))):
            findings.append(Finding("IFRAME-BROAD-ALLOW", "iframe delegates sensitive feature(s) via `allow=`", "low", "potential", loc, f"Observed `allow=\"{allow[:100]}\"`.", "Restrict delegated Permissions Policy features to the minimum required.", "CWE-250", "medium"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"iframe_count": len(parser.frames)}, limitations=["Static HTML check; dynamically created iframes are not inspected."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTML iframe sandbox attributes offline.")
    parser.add_argument("--input", required=True, help="HTML file path.")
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
        report = audit_iframes(path.read_text(encoding="utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
