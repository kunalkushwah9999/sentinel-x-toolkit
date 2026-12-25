#!/usr/bin/env python3
"""Static image & SVG processing security auditor (ImageMagick/Ghostscript/Pillow/sharp/cairosvg).

Checks server-side media conversion handlers offline:
- Shelling out to `convert`/`magick`/`gs` (ImageMagick/Ghostscript delegate/RCE/LFI surface!)
- `cairosvg` SVG conversion without `unsafe=False` / egress restrictions (SSRF/XXE risk!)
- Pillow (`PIL.Image.open`) disabling decompression-bomb check (`MAX_IMAGE_PIXELS = None`)
- `sharp` setting `limitInputPixels: false` (pixel-flood DoS!)

Usage example:
    python3 scripts/13_web_api_elite/image_processing_magick_svg_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static regex scan only; verify container seccomp/policy.xml restrictions separately.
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

TOOL_NAME = "image_processing_magick_svg_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".rb", ".java", ".go"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("IMG-SHELL-IMAGEMAGICK-GS", "high", "CWE-434", re.compile(r"""(?:subprocess\.|exec\(|system\(|shell_exec\()[^\n]{0,80}\b(?:convert|magick|mogrify|gs|ghostscript)\b""", re.I), "Shell invocation of ImageMagick/Ghostscript detected", "Use restrictive `policy.xml`, sandboxed workers, or safer decoders (`sharp`/`libvips`/Pillow) with strict format allowlists."),
    ("IMG-PILLOW-MAX-PIXELS-OFF", "medium", "CWE-400", re.compile(r"MAX_IMAGE_PIXELS\s*=\s*None"), "Pillow MAX_IMAGE_PIXELS disabled (decompression-bomb DoS risk)", "Restore a bounded pixel cap (e.g., 25_000_000 pixels)."),
    ("IMG-SHARP-LIMIT-PIXELS-OFF", "medium", "CWE-400", re.compile(r"limitInputPixels\s*:\s*false", re.I), "sharp limitInputPixels disabled (pixel-flood DoS risk)", "Keep `limitInputPixels` enabled with an explicit safe cap."),
    ("IMG-CAIROSVG-UNSAFE", "high", "CWE-918", re.compile(r"""cairosvg\.(?:svg2png|svg2pdf)\s*\([^)]*unsafe\s*=\s*True""", re.I), "CairoSVG called with unsafe=True (allows external fetches/file reads)", "Set `unsafe=False` and sanitize untrusted SVGs strictly before rasterization."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Image/SVG processing flaw '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static image and SVG processing security auditor.")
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
