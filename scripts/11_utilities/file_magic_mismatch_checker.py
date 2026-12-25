#!/usr/bin/env python3
"""Compare file extensions against basic magic-byte signatures offline (upload/artifact triage).

Useful for file-upload security validation and polyglot/disguised binary triage (e.g., an ELF,
PE executable, HTML/SVG script, or PDF disguised with a `.png` or `.jpg` extension!).

Usage example:
    python3 scripts/11_utilities/file_magic_mismatch_checker.py --input ./uploads --format json

Limitations & false-positive notes:
- Checks leading header bytes only; ZIP-based formats (`.docx`, `.xlsx`, `.apk`, `.jar`, `.aab`)
  share the `PK\\x03\\x04` signature and are grouped safely.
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

TOOL_NAME = "file_magic_mismatch_checker"
TOOL_VERSION = "0.1.0"

SIGNATURES: tuple[tuple[str, bytes, set[str]], ...] = (
    ("png", b"\x89PNG\r\n\x1a\n", {".png"}),
    ("jpeg", b"\xff\xd8\xff", {".jpg", ".jpeg"}),
    ("gif", b"GIF87a", {".gif"}),
    ("gif", b"GIF89a", {".gif"}),
    ("pdf", b"%PDF-", {".pdf"}),
    ("zip", b"PK\x03\x04", {".zip", ".jar", ".apk", ".aab", ".ipa", ".docx", ".xlsx", ".pptx", ".whl", ".odt", ".ods"}),
    ("gzip", b"\x1f\x8b", {".gz", ".tgz"}),
    ("elf", b"\x7fELF", {".elf", ".so", ".bin", ""}),
    ("pe", b"MZ", {".exe", ".dll", ".sys", ".scr"}),
    ("sqlite", b"SQLite format 3\x00", {".sqlite", ".sqlite3", ".db"}),
    ("wasm", b"\x00asm", {".wasm"}),
)
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico"}


def _detect_magic(head: bytes) -> tuple[str, set[str]] | None:
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp", {".webp"}
    for label, sig, exts in SIGNATURES:
        if head.startswith(sig):
            return label, exts
    low = head.lstrip().lower()
    if low.startswith((b"<!doctype html", b"<html", b"<script", b"<svg", b"<?php")):
        return "markup_or_php", {".html", ".htm", ".svg", ".php"}
    return None


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [p for p in sorted(target_path.rglob("*")) if p.is_file() and ".git" not in p.parts]
    findings: list[Finding] = []
    errors: list[str] = []
    mismatches = 0

    for fp in files:
        try:
            with fp.open("rb") as fh:
                head = fh.read(64)
            det = _detect_magic(head)
            if det is None:
                continue
            label, allowed_exts = det
            ext = fp.suffix.lower()
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            if ext not in allowed_exts:
                mismatches += 1
                is_high = (label in {"elf", "pe", "markup_or_php"} and ext in IMAGE_EXTS)
                findings.append(
                    Finding(
                        rule_id="MAGIC-EXTENSION-MISMATCH",
                        title=f"File '{rel}' has extension '{ext or '<none>'}' but magic header is '{label}'",
                        severity="high" if is_high else "medium",
                        status="verified",
                        target=rel,
                        description=f"Detected file signature '{label}' conflicts with declared extension '{ext or '<none>'}' (disguised upload/artifact risk).",
                        remediation="Validate uploaded content strictly using magic-byte allowlists, re-encode images, and serve downloads with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.",
                        cwe="CWE-434",
                        confidence="high",
                        evidence={"detected_type": label, "extension": ext},
                    )
                )
        except OSError as exc:
            errors.append(f"{fp}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "mismatches": mismatches},
        limitations=["Checks leading magic bytes only; does not detect trailing polyglot sections or verify full container integrity."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect file extension vs magic-byte signature mismatches offline.")
    parser.add_argument("--input", required=True, help="File or directory to inspect.")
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
