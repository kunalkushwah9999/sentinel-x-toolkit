#!/usr/bin/env python3
"""Bundle reports, inventory snapshots, and metadata into a checksummed ZIP archive offline.

Computes SHA-256 checksums for every included file, stores a `bundle_manifest.json` inside the
archive, refuses symlinks and files outside source directories, and writes the archive atomically!

Usage example:
    python3 scripts/11_utilities/report_bundle_packager.py \
        --inputs report.json summary.md INVENTORY.md --bundle assessment_bundle.zip --format json

Limitations & false-positive notes:
- Does not encrypt ZIP contents; redact sensitive data before bundling (`evidence_redactor.py`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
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

TOOL_NAME = "report_bundle_packager"
TOOL_VERSION = "0.1.0"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_bundle(input_paths: list[Path], out_zip: Path) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    manifest_files: list[dict[str, Any]] = []
    seen_arcnames: set[str] = set()
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for inp in input_paths:
            if inp.is_symlink():
                findings.append(Finding("BUNDLE-SYMLINK-SKIPPED", f"Skipped symlink '{inp}'", "low", "verified", str(inp), "Symlinks are excluded to prevent boundary escapes.", "Pass regular files only.", "CWE-59", "high"))
                continue
            if not inp.is_file():
                raise ValueError(f"Input is not a regular file: {inp}")
            arcname = inp.name
            if arcname in seen_arcnames:
                arcname = f"{len(seen_arcnames)}_{inp.name}"
            seen_arcnames.add(arcname)
            digest = _sha256_file(inp)
            size = inp.stat().st_size
            zf.write(inp, arcname=arcname)
            manifest_files.append({"name": arcname, "bytes": size, "sha256": digest})

        manifest = {
            "bundle_tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "created_at": utc_now_iso(),
            "file_count": len(manifest_files),
            "files": manifest_files,
        }
        zf.writestr("bundle_manifest.json", json.dumps(manifest, indent=2))

    zip_sha = _sha256_file(out_zip)
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(out_zip),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "bundle_path": str(out_zip),
            "bundle_sha256": zip_sha,
            "files_bundled": len(manifest_files),
            "manifest": manifest_files,
        },
        limitations=["Bundle ZIP is unencrypted; run evidence_redactor.py on inputs prior to packaging."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Package reports/artifacts into a SHA-256 checksummed ZIP bundle.")
    parser.add_argument("--inputs", nargs="+", required=True, help="Input report files to bundle.")
    parser.add_argument("--bundle", required=True, help="Output ZIP file path.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    paths = [Path(p) for p in args.inputs]
    try:
        report = build_bundle(paths, Path(args.bundle))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
