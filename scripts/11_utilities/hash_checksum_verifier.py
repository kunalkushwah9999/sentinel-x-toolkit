#!/usr/bin/env python3
"""Compute and verify SHA-256 / SHA-512 checksum manifests for downloaded artifacts offline.

Modes:
- Generate: `--generate <dir_or_file>` writes standard `<hex>  <relpath>` lines (JSON or text).
- Verify: `--verify <manifest>` checks every listed artifact (rejecting path traversal `..`!).

Usage example:
    python3 scripts/11_utilities/hash_checksum_verifier.py --generate ./artifacts --algo sha256 --output SHA256SUMS
    python3 scripts/11_utilities/hash_checksum_verifier.py --verify SHA256SUMS --base-dir ./artifacts --format json

Limitations & false-positive notes:
- Verifies integrity against a manifest; obtain the manifest itself over a trusted channel.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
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

TOOL_NAME = "hash_checksum_verifier"
TOOL_VERSION = "0.1.0"


def _digest_file(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_manifest(target: Path, algo: str) -> ToolReport:
    started = utc_now_iso()
    files = [target] if target.is_file() else [p for p in sorted(target.rglob("*")) if p.is_file()]
    entries = []
    for fp in files:
        rel = fp.name if target.is_file() else str(fp.relative_to(target))
        entries.append({"file": rel, "algo": algo, "digest": _digest_file(fp, algo)})
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="generate",
        target=str(target),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={"algo": algo, "file_count": len(entries), "checksums": entries, "sha256sums_text": "\n".join(f"{e['digest']}  {e['file']}" for e in entries)},
        limitations=["Generate manifests immediately from trusted artifacts."],
    )


def verify_manifest(manifest: Path, base_dir: Path, algo: str) -> ToolReport:
    started = utc_now_iso()
    root_resolved = base_dir.resolve()
    findings: list[Finding] = []
    ok = 0
    total = 0

    for line_no, raw in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if len(parts) != 2:
            findings.append(Finding("CHECKSUM-MALFORMED-LINE", f"Malformed manifest line {line_no}", "low", "verified", str(manifest), "Expected `<hex>  <relative_path>`.", "Fix checksum manifest formatting.", "CWE-20", "high"))
            continue
        expected, rel = parts[0].strip().lower(), parts[1].lstrip("*").strip()
        total += 1
        candidate = (base_dir / rel).resolve(strict=False)
        if not candidate.is_relative_to(root_resolved):
            findings.append(Finding("CHECKSUM-PATH-TRAVERSAL", f"Manifest entry escapes base directory: '{rel}'", "high", "verified", rel, "Refused to read path outside `--base-dir`.", "Remove path traversal segments from checksum manifest.", "CWE-22", "high"))
            continue
        if not candidate.is_file():
            findings.append(Finding("CHECKSUM-MISSING-FILE", f"Artifact missing: '{rel}'", "high", "verified", rel, "File listed in checksum manifest does not exist.", "Restore missing artifact or update manifest.", "CWE-354", "high"))
            continue
        eff_algo = "sha512" if len(expected) == 128 else ("sha256" if len(expected) == 64 else algo)
        actual = _digest_file(candidate, eff_algo)
        if hmac.compare_digest(actual, expected):
            ok += 1
        else:
            findings.append(Finding("CHECKSUM-MISMATCH", f"Digest mismatch on '{rel}'", "critical", "verified", rel, f"Computed {eff_algo} digest does not match expected manifest hash.", "Quarantine tampered/corrupted artifact and re-download from trusted source.", "CWE-354", "high", evidence={"algo": eff_algo, "expected_prefix": expected[:12], "actual_prefix": actual[:12]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="verify",
        target=str(manifest),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"checked": total, "verified_ok": ok, "failed": total - ok},
        limitations=["Does not verify detached PGP/Sigstore signatures."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate or verify SHA-256/SHA-512 checksum manifests offline.")
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--generate", help="File or directory to hash.")
    grp.add_argument("--verify", help="Checksum manifest file to verify.")
    parser.add_argument("--base-dir", default=".", help="Base directory for --verify (default: cwd).")
    parser.add_argument("--algo", choices=("sha256", "sha512"), default="sha256")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    try:
        if args.generate:
            p = Path(args.generate)
            if not p.exists():
                logger.error("Path not found: %s", p)
                return EXIT_INPUT_ERROR
            report = generate_manifest(p, args.algo)
        else:
            mp = Path(args.verify)
            bd = Path(args.base_dir)
            if not mp.is_file() or not bd.is_dir():
                logger.error("Manifest file or base directory missing.")
                return EXIT_INPUT_ERROR
            report = verify_manifest(mp, bd, args.algo)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
