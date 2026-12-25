#!/usr/bin/env python3
"""Scan a local directory tree for unsafe, escaping, broken, or looping symlinks.

Never follows directory symlinks recursively (avoids infinite loops and boundary
escape!). Checks:
- Symlinks resolving outside the `--root` boundary.
- Symlinks pointing to sensitive system prefixes (`/etc`, `/proc`, `/root`, `/dev`).
- Broken/dangling symlinks.
- Circular symlink loops (`RuntimeError` from `Path.resolve()`).

Usage example:
    python3 scripts/11_utilities/symlink_escape_auditor.py --root ./workspace --format json

Limitations & false-positive notes:
- Legitimate package managers (e.g., virtualenv python binaries) symlink to
  system interpreters outside the workspace; exclude expected dirs with `--exclude-dir`.
"""

from __future__ import annotations

import argparse
import os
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

TOOL_NAME = "symlink_escape_auditor"
TOOL_VERSION = "0.1.0"
SENSITIVE_PREFIXES = ("/etc", "/proc", "/sys", "/root", "/dev")


def scan_symlinks(root_dir: Path, exclude_dirs: set[str]) -> ToolReport:
    started = utc_now_iso()
    root = root_dir.resolve()
    findings: list[Finding] = []
    symlinks_seen = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in exclude_dirs]
        for entry_name in sorted([*dirnames, *filenames]):
            entry = Path(dirpath) / entry_name
            if not entry.is_symlink():
                continue
            symlinks_seen += 1
            rel = entry.relative_to(root).as_posix()
            raw_target = os.readlink(entry)

            # Explicitly follow symlink chain to detect loops deterministically across Python versions.
            cur = entry
            seen_links: set[Path] = set()
            is_loop = False
            while cur.is_symlink():
                if cur in seen_links:
                    is_loop = True
                    break
                seen_links.add(cur)
                nxt = Path(os.readlink(cur))
                cur = nxt if nxt.is_absolute() else (cur.parent / nxt)
                cur = Path(os.path.normpath(str(cur)))

            if is_loop:
                findings.append(
                    Finding(
                        rule_id="SYMLINK-LOOP",
                        title=f"Circular symlink loop detected at '{rel}'",
                        severity="medium",
                        status="verified",
                        target=rel,
                        description=f"Symlink target `{raw_target}` forms a resolution loop.",
                        remediation="Remove or correct the circular symlink.",
                        cwe="CWE-835",
                        confidence="high",
                    )
                )
                continue

            resolved = cur.resolve(strict=False)
            exists = resolved.exists()

            res_str = str(resolved)
            if not resolved.is_relative_to(root):
                is_sens = any(res_str == p or res_str.startswith(p + "/") for p in SENSITIVE_PREFIXES)
                findings.append(
                    Finding(
                        rule_id="SYMLINK-SENSITIVE-ESCAPE" if is_sens else "SYMLINK-ROOT-ESCAPE",
                        title=f"Symlink '{rel}' escapes root boundary",
                        severity="high" if is_sens else "medium",
                        status="verified",
                        target=rel,
                        description=f"Target `{raw_target}` resolves outside `{root}` to `{resolved}`.",
                        remediation="Replace with an in-boundary relative file/link or verify the escape is explicitly intended.",
                        cwe="CWE-59",
                        confidence="high",
                        false_positive_notes="Virtualenv binaries and system toolchain links commonly point outside project roots.",
                    )
                )
            elif not exists:
                findings.append(
                    Finding(
                        rule_id="SYMLINK-BROKEN",
                        title=f"Broken/dangling symlink '{rel}'",
                        severity="info",
                        status="verified",
                        target=rel,
                        description=f"Target `{raw_target}` does not exist.",
                        remediation="Remove the stale symlink or restore its target.",
                        confidence="high",
                    )
                )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(root_dir),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"symlinks_inspected": symlinks_seen},
        limitations=["Never follows directory symlinks during traversal."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit directory trees for escaping/broken/looping symlinks.")
    parser.add_argument("--root", required=True, help="Root directory boundary.")
    parser.add_argument("--exclude-dir", action="append", default=[], help="Directory names to skip.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    root = Path(args.root)
    if not root.is_dir():
        logger.error("Root directory not found: %s", root)
        return EXIT_INPUT_ERROR

    try:
        report = scan_symlinks(root, {".git"} | set(args.exclude_dir))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
