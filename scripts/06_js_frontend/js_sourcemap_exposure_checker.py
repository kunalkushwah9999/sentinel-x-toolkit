#!/usr/bin/env python3
"""Check frontend build artifacts for exposed source maps (`sourceMappingURL` / `.map`).

Inspects JS/CSS files for `sourceMappingURL` comments (including inline
`data:application/json;base64,...` maps!) and inspects `.map` JSON files for
`sourcesContent` (embedded original unminified source code), reporting source
counts and file paths without dumping full source contents.

Usage example:
    python3 scripts/06_js_frontend/js_sourcemap_exposure_checker.py --input ./dist --format json

Limitations & false-positive notes:
- Source maps are fine in private error-tracking uploads (e.g., Sentry) and local
  development builds; flag when shipped inside public production web roots.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "js_sourcemap_exposure_checker"
TOOL_VERSION = "0.1.0"
MAP_URL_RE = re.compile(r"(?://#|/\*#)\s*sourceMappingURL\s*=\s*([^\s*]+)")


def scan_build(target: Path) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    files = [target] if target.is_file() else sorted(target.rglob("*"))
    js_css_scanned = 0
    maps_scanned = 0

    for fp in files:
        if not fp.is_file() or "node_modules" in fp.parts:
            continue
        suf = fp.suffix.lower()
        if suf in {".js", ".mjs", ".css"}:
            js_css_scanned += 1
            text = fp.read_text(encoding="utf-8", errors="ignore")
            for m in MAP_URL_RE.finditer(text):
                ref = m.group(1)
                if ref.startswith("data:"):
                    findings.append(Finding("SOURCEMAP-INLINE-EMBEDDED", f"Inline base64 source map embedded in '{fp.name}'", "medium", "verified", str(fp), "Inline source map exposes original pre-minification source directly inside the bundle.", "Upload hidden source maps to error tracking instead of embedding them inline.", "CWE-540", "high"))
                else:
                    findings.append(Finding("SOURCEMAP-URL-REFERENCE", f"sourceMappingURL reference in '{fp.name}': '{ref[:80]}'", "info", "potential", str(fp), "Confirm `.map` file is not served publicly in production.", "Use hidden source maps (`hidden-source-map`) or restrict `.map` routes at the web server.", "CWE-540", "medium"))
        elif suf == ".map":
            maps_scanned += 1
            try:
                data = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(data, dict) and data.get("version") == 3:
                    sources = data.get("sources") or []
                    has_content = bool(data.get("sourcesContent"))
                    sev = "medium" if has_content else "low"
                    findings.append(
                        Finding(
                            "SOURCEMAP-EXPOSED-CONTENT" if has_content else "SOURCEMAP-EXPOSED-PATHS",
                            f"Source map '{fp.name}' exposes {len(sources)} source path(s)" + (" + full sourcesContent" if has_content else ""),
                            sev,
                            "verified",
                            str(fp),
                            "Production source maps reveal internal directory structure, comments, and unminified logic.",
                            "Strip `.map` files from public production bundles after uploading to private observability tools.",
                            "CWE-540",
                            "high",
                            evidence={"source_count": len(sources), "has_sources_content": has_content, "sample_sources": [str(s) for s in sources[:5]]},
                        )
                    )
            except json.JSONDecodeError:
                continue

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=str(target), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"assets_scanned": js_css_scanned, "maps_scanned": maps_scanned}, limitations=["Does not fetch remote `sourceMappingURL` targets."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect exposed source maps in frontend build directories offline.")
    parser.add_argument("--input", required=True, help="Build file or directory (e.g., ./dist).")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = scan_build(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
