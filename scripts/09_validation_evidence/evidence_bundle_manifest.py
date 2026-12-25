#!/usr/bin/env python3
"""Create deterministic SHA-256 + SHA-512 chain-of-custody manifests for evidence bundles.

Refuses symlinks that escape the bundle root directory and produces canonically
sorted JSON entries suitable for `evidence_integrity_verifier.py`.

Usage example:
    python3 scripts/09_validation_evidence/evidence_bundle_manifest.py \
        --dir ./evidence_bundle --assessment "Q1-AUTH-REVIEW" --output manifest.json

Limitations & false-positive notes:
- Integrity manifests detect post-collection modification; for non-repudiation,
  sign the manifest JSON separately using GPG/Cosign/Sigstore.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "evidence_bundle_manifest"
TOOL_VERSION = "0.1.0"
MANIFEST_SCHEMA = "sentinelx.evidence.manifest.v1"


def _hash_file(path: Path) -> tuple[str, str]:
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h256.update(chunk)
            h512.update(chunk)
    return h256.hexdigest(), h512.hexdigest()


def build_manifest(
    bundle_dir: Path,
    *,
    assessment: str = "",
    operator: str = "",
    exclude_names: set[str] | None = None,
) -> dict[str, Any]:
    root = bundle_dir.resolve()
    excludes = exclude_names or set()
    entries: list[dict[str, Any]] = []
    skipped_symlinks: list[str] = []

    for item in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        rel = item.relative_to(root).as_posix()
        if item.name in excludes or rel in excludes:
            continue
        if item.is_symlink():
            resolved = item.resolve()
            if not resolved.is_relative_to(root):
                raise ValueError(f"Symlink escapes bundle root: {rel}")
            skipped_symlinks.append(rel)
            continue
        if not item.is_file():
            continue
        stat = item.stat()
        sha256_hex, sha512_hex = _hash_file(item)
        mime, _ = mimetypes.guess_type(item.name)
        entries.append(
            {
                "path": rel,
                "size_bytes": stat.st_size,
                "mtime_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                "content_type_hint": mime or "application/octet-stream",
                "sha256": sha256_hex,
                "sha512": sha512_hex,
            }
        )

    canonical_digest = hashlib.sha256(
        json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "schema": MANIFEST_SCHEMA,
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "created_at": utc_now_iso(),
        "assessment": assessment,
        "operator": operator,
        "file_count": len(entries),
        "total_bytes": sum(e["size_bytes"] for e in entries),
        "skipped_internal_symlinks": skipped_symlinks,
        "manifest_digest_sha256": canonical_digest,
        "files": entries,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate SHA-256/SHA-512 manifests for evidence bundles.")
    parser.add_argument("--dir", required=True, help="Evidence bundle directory.")
    parser.add_argument("--output", required=True, help="Output manifest JSON file path.")
    parser.add_argument("--assessment", default="", help="Optional assessment identifier.")
    parser.add_argument("--operator", default="", help="Optional operator/collector label.")
    parser.add_argument("--exclude", action="append", default=[], help="Relative path or filename to exclude.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    bundle = Path(args.dir)
    if not bundle.is_dir():
        logger.error("Bundle directory not found: %s", bundle)
        return EXIT_INPUT_ERROR

    out_path = Path(args.output).resolve()
    excludes = set(args.exclude)
    if out_path.is_relative_to(bundle.resolve()):
        excludes.add(out_path.relative_to(bundle.resolve()).as_posix())

    try:
        manifest = build_manifest(bundle, assessment=args.assessment, operator=args.operator, exclude_names=excludes)
        atomic_write_text(out_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        return 0
    except ValueError as exc:
        logger.error("Safety/validation error: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
