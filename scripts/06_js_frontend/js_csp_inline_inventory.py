#!/usr/bin/env python3
"""Inventory inline scripts, styles, event handlers, and javascript: URIs to aid CSP rollout.

Uses stdlib `html.parser` to parse HTML templates/build outputs, computes exact SHA-256 CSP
hashes (base64, per W3C CSP3) for inline `<script>` and `<style>` blocks (excluding non-executable
JSON data blocks like `application/ld+json`), and flags inline `on*=` handlers and `javascript:` URIs.

Usage example:
    python3 scripts/06_js_frontend/js_csp_inline_inventory.py \
        --input ./dist --format json

Limitations & false-positive notes:
- Server-side template tags (Jinja/EJS/JSX) inside inline scripts change the runtime hash;
  prefer nonces for dynamic inline scripts and hashes only for static built HTML.
- Does not emit raw script bodies in report output to avoid leaking embedded secrets.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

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

TOOL_NAME = "js_csp_inline_inventory"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
SCAN_EXTS = {".html", ".htm"}
MAX_FILE_BYTES = 2_000_000

DATA_SCRIPT_TYPES = {
    "application/json",
    "application/ld+json",
    "application/manifest+json",
    "text/template",
    "text/x-template",
    "text/plain",
}
URL_ATTRS = {"href", "src", "action", "formaction", "data", "xlink:href"}


def _csp_sha256(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return f"'sha256-{base64.b64encode(digest).decode('ascii')}'"


class _CSPInventoryParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.in_tag: str | None = None
        self.tag_attrs: dict[str, str] = {}
        self.tag_line = 0
        self.buf: list[str] = []
        self.inline_scripts: list[dict[str, Any]] = []
        self.inline_styles: list[dict[str, Any]] = []
        self.event_handlers: list[dict[str, Any]] = []
        self.js_uris: list[dict[str, Any]] = []
        self.nonce_scripts = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        line, _ = self.getpos()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            val = v or ""
            attr_map[kl] = val
            if kl.startswith("on") and len(kl) > 2:
                self.event_handlers.append({"tag": t, "attr": kl, "line": line})
            if kl in URL_ATTRS and val.lstrip().lower().startswith("javascript:"):
                self.js_uris.append({"tag": t, "attr": kl, "line": line})

        if t == "script":
            if "nonce" in attr_map:
                self.nonce_scripts += 1
            if "src" not in attr_map:
                self.in_tag = "script"
                self.tag_attrs = attr_map
                self.tag_line = line
                self.buf = []
        elif t == "style":
            self.in_tag = "style"
            self.tag_attrs = attr_map
            self.tag_line = line
            self.buf = []

    def handle_data(self, data: str) -> None:
        if self.in_tag:
            self.buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == self.in_tag:
            body = "".join(self.buf)
            if t == "script":
                stype = self.tag_attrs.get("type", "").split(";", 1)[0].strip().lower()
                if body.strip() and stype not in DATA_SCRIPT_TYPES:
                    self.inline_scripts.append(
                        {
                            "line": self.tag_line,
                            "type": stype or "text/javascript",
                            "length": len(body),
                            "has_nonce": "nonce" in self.tag_attrs,
                            "sha256": _csp_sha256(body),
                            "contains_template_expr": ("{{" in body or "{%" in body or "<%" in body),
                        }
                    )
            elif t == "style" and body.strip():
                self.inline_styles.append(
                    {
                        "line": self.tag_line,
                        "length": len(body),
                        "has_nonce": "nonce" in self.tag_attrs,
                        "sha256": _csp_sha256(body),
                    }
                )
            self.in_tag = None
            self.buf = []
            self.tag_attrs = {}


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        item for item in sorted(path.rglob("*"))
        if not any(part in SKIP_DIRS for part in item.parts)
        and item.is_file() and item.suffix.lower() in SCAN_EXTS
    ]


def analyze_html(content: str, rel_target: str) -> tuple[list[Finding], dict[str, Any]]:
    parser = _CSPInventoryParser()
    parser.feed(content)
    parser.close()

    findings: list[Finding] = []
    script_hashes = sorted({s["sha256"] for s in parser.inline_scripts if not s["has_nonce"]})
    style_hashes = sorted({s["sha256"] for s in parser.inline_styles if not s["has_nonce"]})

    for sc in parser.inline_scripts:
        if sc["has_nonce"]:
            continue
        findings.append(
            Finding(
                rule_id="CSP-INLINE-SCRIPT",
                title="Inline <script> blocks strict CSP without 'unsafe-inline', nonce, or hash",
                severity="medium" if sc["contains_template_expr"] else "low",
                status="informational" if not sc["contains_template_expr"] else "potential",
                target=f"{rel_target}:{sc['line']}",
                description=(
                    f"Inline script ({sc['length']} chars) requires hash {sc['sha256']} or a per-response nonce under strict CSP."
                    + (" Contains template markers; hash will vary per render." if sc["contains_template_expr"] else "")
                ),
                remediation="Move script logic to an external static file or apply a cryptographically random CSP nonce / generated SHA-256 hash.",
                cwe="CWE-79",
                confidence="high",
                evidence={"line": sc["line"], "sha256": sc["sha256"], "type": sc["type"], "dynamic_template": sc["contains_template_expr"]},
            )
        )

    for ev in parser.event_handlers:
        findings.append(
            Finding(
                rule_id="CSP-INLINE-EVENT-HANDLER",
                title=f"Inline DOM event handler '{ev['attr']}' on <{ev['tag']}>",
                severity="medium",
                status="verified",
                target=f"{rel_target}:{ev['line']}",
                description="Inline event handlers are blocked by CSP unless 'unsafe-inline' or 'unsafe-hashes' is allowed.",
                remediation="Replace inline event attributes with addEventListener() in external scripts.",
                cwe="CWE-79",
                confidence="high",
                evidence=ev,
            )
        )

    for js_uri in parser.js_uris:
        findings.append(
            Finding(
                rule_id="CSP-JAVASCRIPT-URI",
                title=f"javascript: URI used in '{js_uri['attr']}' on <{js_uri['tag']}>",
                severity="medium",
                status="verified",
                target=f"{rel_target}:{js_uri['line']}",
                description="javascript: URIs execute inline code and violate strict CSP without 'unsafe-inline'.",
                remediation="Use <button type='button'> with an external click listener instead of javascript: URIs.",
                cwe="CWE-79",
                confidence="high",
                evidence=js_uri,
            )
        )

    if style_hashes:
        findings.append(
            Finding(
                rule_id="CSP-INLINE-STYLE",
                title=f"{len(style_hashes)} unique inline <style> block(s) detected",
                severity="info",
                status="informational",
                target=rel_target,
                description="Inline style tags require hashes or nonces to drop style-src 'unsafe-inline'.",
                remediation="Externalize stylesheets or add generated SHA-256 hashes/nonces to style-src.",
                cwe="CWE-693",
                confidence="high",
                evidence={"count": len(style_hashes), "sha256_hashes": style_hashes[:25]},
            )
        )

    summary = {
        "inline_scripts": len(parser.inline_scripts),
        "nonce_scripts": parser.nonce_scripts,
        "inline_styles": len(parser.inline_styles),
        "event_handlers": len(parser.event_handlers),
        "javascript_uris": len(parser.js_uris),
        "script_sha256_hashes": script_hashes,
        "style_sha256_hashes": style_hashes,
    }
    return findings, summary


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    all_script_hashes: set[str] = set()
    all_style_hashes: set[str] = set()
    total_handlers = 0
    total_js_uris = 0
    skipped_large = 0

    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            f_list, meta = analyze_html(text, rel)
            findings.extend(f_list)
            all_script_hashes.update(meta["script_sha256_hashes"])
            all_style_hashes.update(meta["style_sha256_hashes"])
            total_handlers += meta["event_handlers"]
            total_js_uris += meta["javascript_uris"]
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    suggested_script_src = " ".join(["'self'"] + sorted(all_script_hashes))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files) - skipped_large,
            "skipped_large_files": skipped_large,
            "unique_script_hashes": sorted(all_script_hashes),
            "unique_style_hashes": sorted(all_style_hashes),
            "inline_event_handlers": total_handlers,
            "javascript_uris": total_js_uris,
            "draft_script_src_directive": f"script-src {suggested_script_src}",
        },
        limitations=[
            "Hashes are computed on raw file text; normalize server-side templates before deploying CSP.",
            "Inline style='' attributes on individual elements are not hashed (CSP3 requires 'unsafe-hashes').",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inventory inline scripts/styles/handlers in HTML and compute CSP SHA-256 hashes.")
    parser.add_argument("--input", required=True, help="HTML file or directory to analyze.")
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
        logger.error("Analysis failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
