#!/usr/bin/env python3
"""Static auditor for server-side file-upload handlers (CWE-434 / CWE-22).

Inspects Python, JS/TS, PHP, Java, and Go source files handling multipart/file uploads for:
- Saving files using unsanitized client `filename` / `originalname` (path traversal / overwrite!)
- Trusting client-supplied `content_type` / `mimetype` header without magic-byte inspection
- Missing extension allowlist checks or max file-size limits
- Allowing active-content extensions (`.svg`, `.html`, `.htm`, `.php`, `.jsp`, `.aspx`)
- Unsafe archive extraction (`extractall` without member path checks / zip-slip risk)

Usage example:
    python3 scripts/13_web_api_elite/file_upload_handler_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Static heuristics inspect files mentioning upload primitives; storage-bucket policies or
  reverse-proxy body-size limits configured externally are not visible.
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

TOOL_NAME = "file_upload_handler_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".java", ".go"}
UPLOAD_CTX_RE = re.compile(r"(upload|multipart|request\.files|multer|file\.originalname|UploadFile|move_uploaded_file|\$_FILES)", re.I)

UNSAFE_FILENAME_RE = re.compile(r"""(?:os\.path\.join\s*\([^;\n]*\.filename\b|Path\s*\([^;\n]*\.filename\b|\.save\s*\([^;\n]*\.filename\b|path\.join\s*\([^;\n]*\.originalname\b|move_uploaded_file\s*\([^;\n]*\$_FILES\[[^\]]+\]\[['"]name['"]\])""", re.I)
CLIENT_MIME_ONLY_RE = re.compile(r"""(?:\.content_type\s*(?:==|in\b)|\.mimetype\s*(?:===?|includes)|\$_FILES\[[^\]]+\]\[['"]type['"]\])""", re.I)
UNSAFE_EXTRACT_RE = re.compile(r"""\.(?:extractall|unzip)\s*\(""", re.I)
ACTIVE_EXT_ALLOW_RE = re.compile(r"""(?:allowed|ext(?:ensions)?|accept)[^\n]{0,80}['"](?:\.?svg|\.?html?|\.?php|\.?jsp|\.?aspx)['"]""", re.I)

SAFE_NAME_RE = re.compile(r"(?:secure_filename|uuid4|uuid\.uuid4|randomUUID|basename|sanitize)", re.I)
MAGIC_CHECK_RE = re.compile(r"(?:magic\.|filetype|imghdr|Image\.open|file-type|fileTypeFromBuffer|detectContentType)", re.I)
EXT_ALLOW_RE = re.compile(r"(?:ALLOWED_EXT|allowed_ext|allowlist|extname|suffix\.lower|path\.extname)", re.I)
SIZE_LIMIT_RE = re.compile(r"(?:MAX_CONTENT_LENGTH|max_size|maxSize|fileSize|limits\s*:|size\s*[><])", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not UPLOAD_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    has_safe_name = bool(SAFE_NAME_RE.search(content))
    has_magic = bool(MAGIC_CHECK_RE.search(content))

    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if UNSAFE_FILENAME_RE.search(line) and not has_safe_name:
            findings.append(Finding("UPLOAD-UNSANITIZED-FILENAME", "Upload path uses client-supplied filename without visible sanitization", "high", "potential", loc, "Direct use of client `filename`/`originalname` risks path traversal or file overwrite (CWE-22).", "Generate a random server-side UUID filename and store original name only as DB metadata.", "CWE-22", "medium"))
        if CLIENT_MIME_ONLY_RE.search(line) and not has_magic:
            findings.append(Finding("UPLOAD-CLIENT-MIME-TRUST", "Upload validation relies on client Content-Type header without magic-byte check", "medium", "potential", loc, "Client-declared MIME types are trivially spoofed.", "Verify file signatures server-side (magic bytes / image decoder re-encode) and serve with `X-Content-Type-Options: nosniff`.", "CWE-434", "medium"))
        if ACTIVE_EXT_ALLOW_RE.search(line):
            findings.append(Finding("UPLOAD-ACTIVE-EXTENSION-ALLOWED", "Upload allowlist permits active/scriptable extension (svg/html/php/jsp)", "high", "potential", loc, "Uploading `.svg`/`.html` or executable script extensions risks stored XSS or server execution.", "Exclude active extensions or serve user content from a sandboxed domain with `Content-Disposition: attachment`.", "CWE-434", "medium"))
        if UNSAFE_EXTRACT_RE.search(line):
            findings.append(Finding("UPLOAD-UNSAFE-ARCHIVE-EXTRACT", "Archive extractall() called in upload handler (zip-slip review)", "high", "potential", loc, "Unvalidated archive member paths can write outside the destination directory (CWE-22).", "Validate each member's normalized destination stays within target root and enforce decompressed size caps.", "CWE-22", "medium"))

    if not EXT_ALLOW_RE.search(content):
        findings.append(Finding("UPLOAD-NO-EXT-ALLOWLIST", "Upload handler lacks visible file extension allowlist", "medium", "potential", rel, "Missing extension allowlisting broadens unsafe-upload exposure.", "Enforce an explicit strict allowlist of required file extensions.", "CWE-434", "low"))
    if not SIZE_LIMIT_RE.search(content):
        findings.append(Finding("UPLOAD-NO-SIZE-LIMIT", "Upload handler lacks visible maximum file-size enforcement", "low", "potential", rel, "Unbounded uploads risk disk/memory exhaustion (API4:2023).", "Enforce strict file size and multipart field limits at both proxy and application layers.", "CWE-400", "low"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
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
        metadata={"files_scanned": len(files)},
        limitations=["Static source audit only; upstream Nginx/CDN body limits and object-storage settings are outside scope."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for file-upload handlers (CWE-434 / CWE-22).")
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
