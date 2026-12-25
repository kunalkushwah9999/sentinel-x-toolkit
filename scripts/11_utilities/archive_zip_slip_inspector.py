#!/usr/bin/env python3
"""Safely inspect `.zip` and `.tar*` archives for Zip-Slip and bomb risks WITHOUT extracting.

Checks member metadata only (never writes archive contents to disk!):
- Path traversal (`..`), absolute paths, Windows drive prefixes, backslashes, NUL bytes.
- Tar symlinks / hardlinks resolving outside archive root or absolute targets.
- Special device/FIFO/character/block entries inside tar archives.
- Duplicate member names (parser-differential shadowing risk).
- Extreme compression ratios (default >100:1 on entries >=1 MiB) and total uncompressed
  size threshold (default 500 MiB) as zip-bomb indicators.

Usage example:
    python3 scripts/11_utilities/archive_zip_slip_inspector.py --input artifact.zip --format json

Limitations & false-positive notes:
- Inspects archive headers only; does not scan nested archives or inner file payloads.
- Highly compressible text/log files legitimately exceed 100:1 compression ratios.
"""

from __future__ import annotations

import argparse
import posixpath
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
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

TOOL_NAME = "archive_zip_slip_inspector"
TOOL_VERSION = "0.1.0"


def _check_member_path(name: str) -> list[str]:
    issues: list[str] = []
    if "\x00" in name:
        issues.append("nul_byte")
    if "\\" in name:
        issues.append("backslash_path")
    if name.startswith("/") or name.startswith("\\"):
        issues.append("absolute_path")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        issues.append("drive_prefix")
    norm = name.replace("\\", "/")
    if ".." in PurePosixPath(norm).parts:
        issues.append("traversal_dotdot")
    return issues


def _inspect_zip(path: Path, max_ratio: float, max_total_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    seen: set[str] = set()
    total_uncomp = 0
    total_comp = 0
    count = 0

    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            count += 1
            name = info.filename
            total_uncomp += info.file_size
            total_comp += info.compress_size

            for issue in _check_member_path(name):
                findings.append(
                    Finding(
                        rule_id=f"ARCHIVE-ZIPSLIP-{issue.upper()}",
                        title=f"Unsafe zip member path ({issue}): '{name[:100]}'",
                        severity="high",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Extracting this member without canonical root-boundary checks risks Zip-Slip arbitrary file write.",
                        remediation="Resolve destination paths canonically and verify `target.is_relative_to(dest_root)` before extraction.",
                        cwe="CWE-22",
                        confidence="high",
                    )
                )

            if name in seen:
                findings.append(
                    Finding(
                        rule_id="ARCHIVE-DUPLICATE-MEMBER",
                        title=f"Duplicate archive member name: '{name[:100]}'",
                        severity="low",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Duplicate entries can cause inconsistent behavior between security scanners and extractors.",
                        remediation="Rebuild archive with unique member paths.",
                        cwe="CWE-436",
                        confidence="high",
                    )
                )
            seen.add(name)

            # Check Unix symlink mode bits inside zip external_attr
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                findings.append(
                    Finding(
                        rule_id="ARCHIVE-ZIP-SYMLINK",
                        title=f"ZIP contains symlink entry: '{name[:100]}'",
                        severity="medium",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Symlinks in untrusted ZIP archives can redirect later file writes outside extraction roots.",
                        remediation="Reject or skip symlink entries during extraction.",
                        cwe="CWE-59",
                        confidence="high",
                    )
                )

            if info.file_size >= 1_048_576:
                ratio = info.file_size / max(1, info.compress_size)
                if ratio > max_ratio:
                    findings.append(
                        Finding(
                            rule_id="ARCHIVE-HIGH-COMPRESSION-RATIO",
                            title=f"High compression ratio ({ratio:.1f}:1) on '{name[:80]}'",
                            severity="medium",
                            status="potential",
                            target=f"{path}::{name[:120]}",
                            description=f"Compressed={info.compress_size}B, uncompressed={info.file_size}B (zip-bomb indicator).",
                            remediation="Enforce strict per-file and total byte limits while streaming extraction.",
                            cwe="CWE-409",
                            confidence="medium",
                            false_positive_notes="Highly repetitive logs/JSON/XML can legitimately exceed 100:1.",
                        )
                    )

    if total_uncomp > max_total_bytes:
        findings.append(
            Finding(
                rule_id="ARCHIVE-TOTAL-SIZE-EXCEEDED",
                title=f"Total uncompressed size ({total_uncomp}B) exceeds limit ({max_total_bytes}B)",
                severity="medium",
                status="verified",
                target=str(path),
                description="Large aggregate extraction size risks disk exhaustion.",
                remediation="Enforce cumulative extraction quotas.",
                cwe="CWE-409",
                confidence="high",
            )
        )

    return findings, {"format": "zip", "member_count": count, "total_compressed_bytes": total_comp, "total_uncompressed_bytes": total_uncomp}


def _inspect_tar(path: Path, max_total_bytes: int) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    seen: set[str] = set()
    total_uncomp = 0
    count = 0

    with tarfile.open(path, "r:*") as tf:
        for member in tf.getmembers():
            count += 1
            name = member.name
            total_uncomp += member.size

            for issue in _check_member_path(name):
                findings.append(
                    Finding(
                        rule_id=f"ARCHIVE-ZIPSLIP-{issue.upper()}",
                        title=f"Unsafe tar member path ({issue}): '{name[:100]}'",
                        severity="high",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Unsafe member path risks path traversal outside destination root.",
                        remediation="Use Python 3.12+ `tarfile.extractall(filter='data')` or validate canonical destinations manually.",
                        cwe="CWE-22",
                        confidence="high",
                    )
                )

            if name in seen:
                findings.append(
                    Finding(
                        rule_id="ARCHIVE-DUPLICATE-MEMBER",
                        title=f"Duplicate tar member name: '{name[:100]}'",
                        severity="low",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Duplicate archive entries risk shadowing discrepancies.",
                        remediation="Rebuild archive with unique member names.",
                        cwe="CWE-436",
                        confidence="high",
                    )
                )
            seen.add(name)

            if member.issym() or member.islnk():
                link_t = member.linkname
                parent = posixpath.dirname(name.replace("\\", "/")) or "."
                resolved = posixpath.normpath(posixpath.join(parent, link_t.replace("\\", "/")))
                if link_t.startswith("/") or resolved == ".." or resolved.startswith("../"):
                    findings.append(
                        Finding(
                            rule_id="ARCHIVE-ESCAPING-LINK",
                            title=f"Tar symlink/hardlink escapes archive root: '{name}' -> '{link_t}'",
                            severity="high",
                            status="verified",
                            target=f"{path}::{name[:120]}",
                            description="Link target escapes the extraction root directory.",
                            remediation="Reject links pointing outside the destination root (use `filter='data'`).",
                            cwe="CWE-59",
                            confidence="high",
                        )
                    )
            elif member.isdev() or member.isfifo():
                findings.append(
                    Finding(
                        rule_id="ARCHIVE-SPECIAL-DEVICE",
                        title=f"Tar contains special device/FIFO entry: '{name[:100]}'",
                        severity="high",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Device nodes and FIFOs should not appear in untrusted application archives.",
                        remediation="Reject special device/FIFO entries prior to extraction.",
                        cwe="CWE-59",
                        confidence="high",
                    )
                )

    if total_uncomp > max_total_bytes:
        findings.append(
            Finding(
                rule_id="ARCHIVE-TOTAL-SIZE-EXCEEDED",
                title=f"Total uncompressed size ({total_uncomp}B) exceeds limit ({max_total_bytes}B)",
                severity="medium",
                status="verified",
                target=str(path),
                description="Large aggregate extraction size risks disk exhaustion.",
                remediation="Enforce cumulative extraction quotas.",
                cwe="CWE-409",
                confidence="high",
            )
        )

    return findings, {"format": "tar", "member_count": count, "total_uncompressed_bytes": total_uncomp}


def inspect_archive(path: Path, *, max_ratio: float = 100.0, max_total_bytes: int = 500 * 1024 * 1024) -> ToolReport:
    started = utc_now_iso()
    if zipfile.is_zipfile(path):
        findings, meta = _inspect_zip(path, max_ratio, max_total_bytes)
    elif tarfile.is_tarfile(path):
        findings, meta = _inspect_tar(path, max_total_bytes)
    else:
        raise ValueError(f"Unsupported or corrupt archive format: {path}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata=meta,
        limitations=[
            "Metadata-only inspection; archive contents are never extracted or scanned recursively.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect ZIP/TAR archives for Zip-Slip and bomb risks without extracting.")
    parser.add_argument("--input", required=True, help="Path to .zip, .tar, .tar.gz, .tgz, .tar.bz2, or .tar.xz file.")
    parser.add_argument("--max-ratio", type=float, default=100.0, help="Compression ratio warning threshold (default: 100.0).")
    parser.add_argument("--max-total-bytes", type=int, default=500 * 1024 * 1024, help="Total uncompressed size threshold in bytes.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Archive file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = inspect_archive(path, max_ratio=args.max_ratio, max_total_bytes=args.max_total_bytes)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
        logger.error("Invalid/corrupt archive: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
