#!/usr/bin/env python3
"""Inventory external third-party scripts, stylesheets, and iframes from HTML/JS builds offline.

Parses HTML via stdlib `html.parser` (and optional external CDN URL extraction in JS/HTML):
- Inventories external origins (`host`), asset tags (`script`, `link`, `iframe`), and CDN version pinning
- Flags plaintext `http://` external scripts/resources (CWE-319 / CWE-829)
- Flags external `<script>`/`<link rel="stylesheet">` missing SRI `integrity` attributes
- Flags unpinned/floating CDN URLs (`@latest`, unversioned major tags, `latest.js`)
- Optionally highlights origins outside `--first-party-host`

Usage example:
    python3 scripts/06_js_frontend/js_third_party_inventory.py \
        --input ./dist --first-party-host app.example.test --format json

Limitations & false-positive notes:
- Dynamically injected scripts (`document.createElement('script')`) are only flagged if literal URLs
  appear in JS; runtime network capture (HAR) reveals lazy-loaded dependencies.
"""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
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

TOOL_NAME = "js_third_party_inventory"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
HTML_EXTS = {".html", ".htm"}
CDN_FLOATING_RE = re.compile(r"(?:@latest(?:/|$)|@next(?:/|$)|/latest(?:\.min)?\.js|/v\d+(?:\.x)?(?:/|$))", re.I)


class _AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        line, _ = self.getpos()
        url = ""
        if t == "script" and amap.get("src"):
            url = amap["src"].strip()
        elif t == "link" and amap.get("href") and "stylesheet" in amap.get("rel", "").lower():
            url = amap["href"].strip()
        elif t == "iframe" and amap.get("src"):
            url = amap["src"].strip()
        else:
            return

        if not url or (url.startswith("/") and not url.startswith("//")) or url.startswith(("./", "../", "#", "data:", "blob:")):
            return
        norm_url = f"https:{url}" if url.startswith("//") else url
        parsed = urlparse(norm_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return
        self.items.append(
            {
                "tag": t,
                "url": norm_url[:200],
                "scheme": "protocol-relative" if url.startswith("//") else parsed.scheme.lower(),
                "host": parsed.hostname.lower(),
                "has_integrity": bool(amap.get("integrity", "").strip()),
                "crossorigin": amap.get("crossorigin", ""),
                "referrerpolicy": amap.get("referrerpolicy", ""),
                "line": line,
            }
        )


def _is_first_party(host: str, first_party: set[str]) -> bool:
    for fp in first_party:
        if host == fp or host.endswith("." + fp):
            return True
    return False


def audit_path(target_path: Path, first_party_hosts: list[str] | None = None) -> ToolReport:
    started = utc_now_iso()
    fp_set = {h.strip().lower().lstrip(".") for h in (first_party_hosts or []) if h.strip()}
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in HTML_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    inventory: list[dict[str, Any]] = []
    third_party_hosts: set[str] = set()

    for fpath in files:
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            parser = _AssetParser()
            parser.feed(text)
            parser.close()
            for item in parser.items:
                is_tp = not _is_first_party(item["host"], fp_set) if fp_set else True
                item["file"] = rel
                item["third_party"] = is_tp
                inventory.append(item)
                if is_tp:
                    third_party_hosts.add(item["host"])
                loc = f"{rel}:{item['line']}"
                if item["scheme"] == "http":
                    findings.append(Finding("TP-HTTP-RESOURCE", f"Plaintext HTTP external <{item['tag']}> from '{item['host']}'", "high", "verified", loc, "Loading external code/styles over HTTP enables MitM tampering.", "Switch resource URL to HTTPS.", "CWE-319", "high", evidence={"host": item["host"], "tag": item["tag"]}))
                elif item["scheme"] == "protocol-relative":
                    findings.append(Finding("TP-PROTOCOL-RELATIVE", f"Protocol-relative <{item['tag']}> URL for '{item['host']}'", "low", "verified", loc, "Protocol-relative URLs fall back to HTTP on plaintext pages.", "Use explicit `https://` URLs.", "CWE-319", "high"))
                if item["tag"] in {"script", "link"} and is_tp and not item["has_integrity"]:
                    findings.append(Finding("TP-MISSING-SRI", f"Third-party <{item['tag']}> from '{item['host']}' missing SRI integrity", "medium" if item["tag"] == "script" else "low", "verified", loc, "Without Subresource Integrity, a compromised CDN can deliver arbitrary code.", "Add `integrity='sha384-...' crossorigin='anonymous'` or self-host immutable bundles.", "CWE-829", "high", evidence={"host": item["host"], "url": item["url"]}, false_positive_notes="Dynamic/frequently mutated analytics tags often cannot use static SRI hashes; evaluate sandboxing or CSP controls."))
                if item["tag"] in {"script", "link"} and CDN_FLOATING_RE.search(item["url"]):
                    findings.append(Finding("TP-FLOATING-VERSION", f"Floating/unpinned CDN version on <{item['tag']}> from '{item['host']}'", "medium", "potential", loc, "Unpinned tags like `@latest` pull mutable upstream releases without review.", "Pin to an exact immutable version with SRI hash.", "CWE-829", "high", evidence={"url": item["url"]}))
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
        metadata={
            "files_scanned": len(files),
            "external_assets": len(inventory),
            "third_party_hosts": sorted(third_party_hosts),
            "assets": inventory,
        },
        limitations=["Parses static HTML tags only; runtime JS lazy-loaded scripts require HAR capture."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inventory third-party scripts, styles, and iframes in HTML.")
    parser.add_argument("--input", required=True, help="HTML file or build directory.")
    parser.add_argument("--first-party-host", action="append", default=[], help="Repeatable first-party host to exclude from third-party tagging.")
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
        report = audit_path(target, args.first_party_host)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
