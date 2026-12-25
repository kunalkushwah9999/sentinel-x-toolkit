#!/usr/bin/env python3
"""Verify an evidence bundle directory against a chain-of-custody manifest JSON.

Detects:
- Manifest root digest mismatch (tampered manifest metadata/list).
- Unsafe manifest paths (`..`, absolute paths, Windows drives, backslashes).
- Missing files, SHA-256 / SHA-512 hash mismatches, file size mismatches.
- Unexpected extra files added to the directory (unless excluded).
- Symlink substitution attacks (replacing a regular file with a symlink).

Exits with code `1` on ANY integrity discrepancy so CI/pipelines fail closed.

Usage example:
    python3 scripts/09_validation_evidence/evidence_integrity_verifier.py \
        --dir ./evidence_bundle --manifest manifest.json --format json

Limitations & false-positive notes:
- Without an external detached signature (e.g., Sigstore/GPG), an attacker able
  to rewrite both bundle files and the manifest JSON could recompute digests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath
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

TOOL_NAME = "evidence_integrity_verifier"
TOOL_VERSION = "0.1.0"


def _is_safe_rel_path(raw: str) -> bool:
    if not raw or "\\" in raw or raw.startswith("/") or "\x00" in raw:
        return False
    p = PurePosixPath(raw)
    if p.is_absolute() or ".." in p.parts:
        return False
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        return False
    return True


def _hash_file(path: Path) -> tuple[str, str]:
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h256.update(chunk)
            h512.update(chunk)
    return h256.hexdigest(), h512.hexdigest()


def verify_bundle(bundle_dir: Path, manifest: dict[str, Any], *, exclude_names: set[str] | None = None) -> dict[str, Any]:
    root = bundle_dir.resolve()
    excludes = exclude_names or set()
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("Manifest JSON missing 'files' array.")

    issues: list[dict[str, str]] = []
    expected_digest = manifest.get("manifest_digest_sha256")
    computed_digest = hashlib.sha256(
        json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if expected_digest and expected_digest != computed_digest:
        issues.append({"kind": "manifest_digest_mismatch", "path": "<manifest>", "detail": "manifest_digest_sha256 does not match 'files' array."})

    expected_paths: set[str] = set()
    verified_count = 0

    for entry in files:
        if not isinstance(entry, dict):
            issues.append({"kind": "malformed_entry", "path": "<manifest>", "detail": "Non-object entry in manifest."})
            continue
        rel = str(entry.get("path", ""))
        if not _is_safe_rel_path(rel):
            issues.append({"kind": "unsafe_manifest_path", "path": rel, "detail": "Manifest path escapes root or is invalid."})
            continue
        expected_paths.add(rel)
        target = root / rel
        if target.is_symlink():
            issues.append({"kind": "symlink_substitution", "path": rel, "detail": "Expected regular file, found symlink."})
            continue
        if not target.is_file():
            issues.append({"kind": "missing_file", "path": rel, "detail": "File listed in manifest does not exist."})
            continue
        if not target.resolve().is_relative_to(root):
            issues.append({"kind": "path_escape", "path": rel, "detail": "Resolved file escapes bundle root."})
            continue

        actual_size = target.stat().st_size
        actual_256, actual_512 = _hash_file(target)
        ok = True
        if "size_bytes" in entry and actual_size != entry["size_bytes"]:
            issues.append({"kind": "size_mismatch", "path": rel, "detail": f"Expected {entry['size_bytes']} bytes, got {actual_size}."})
            ok = False
        if entry.get("sha256") != actual_256:
            issues.append({"kind": "sha256_mismatch", "path": rel, "detail": "SHA-256 digest mismatch."})
            ok = False
        if "sha512" in entry and entry.get("sha512") != actual_512:
            issues.append({"kind": "sha512_mismatch", "path": rel, "detail": "SHA-512 digest mismatch."})
            ok = False
        if ok:
            verified_count += 1

    # Detect unexpected extra files inside bundle dir
    extra_files: list[str] = []
    for item in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        rel = item.relative_to(root).as_posix()
        if item.name in excludes or rel in excludes:
            continue
        if item.is_file() and rel not in expected_paths:
            extra_files.append(rel)
            issues.append({"kind": "unexpected_extra_file", "path": rel, "detail": "File is not recorded in the manifest."})

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "verified_at": utc_now_iso(),
        "bundle_dir": str(bundle_dir),
        "integrity_ok": len(issues) == 0,
        "manifest_file_count": len(files),
        "verified_count": verified_count,
        "extra_file_count": len(extra_files),
        "issue_count": len(issues),
        "issues": issues,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify evidence bundle integrity against a manifest JSON.")
    parser.add_argument("--dir", required=True, help="Evidence bundle directory.")
    parser.add_argument("--manifest", required=True, help="Path to manifest JSON file.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="Optional output file path.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    bundle = Path(args.dir)
    manifest_p = Path(args.manifest)
    if not bundle.is_dir() or not manifest_p.is_file():
        logger.error("Bundle directory or manifest file not found.")
        return EXIT_INPUT_ERROR

    excludes: set[str] = set()
    if manifest_p.resolve().is_relative_to(bundle.resolve()):
        excludes.add(manifest_p.resolve().relative_to(bundle.resolve()).as_posix())

    try:
        manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Manifest root must be a JSON object.")
        result = verify_bundle(bundle, manifest, exclude_names=excludes)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid manifest: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR

    if args.format == "json":
        rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Integrity OK: {result['integrity_ok']} | Verified: {result['verified_count']}/{result['manifest_file_count']} | Issues: {result['issue_count']}",
        ]
        for iss in result["issues"]:
            lines.append(f"  - [{iss['kind']}] {iss['path']}: {iss['detail']}")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)

    return 0 if result["integrity_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
