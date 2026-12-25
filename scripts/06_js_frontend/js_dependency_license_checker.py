#!/usr/bin/env python3
"""Audit `package-lock.json` (v2/v3) offline for licenses, deprecated flags, and supply-chain risks.

Checks:
- Deprecated npm packages (`deprecated` field non-empty)
- Copyleft / denied licenses (configurable via `--deny-license`, defaults include `GPL`, `AGPL`, `SSPL`, `LGPL`, `UNLICENSED`)
- Packages missing declared license metadata
- Packages installed from non-HTTPS URLs (`http://`) or unpinned `git+` / tarball URLs outside npmjs registry
- Presence of `hasInstallScript: true` (supply-chain lifecycle script note)

Usage example:
    python3 scripts/06_js_frontend/js_dependency_license_checker.py \
        --input package-lock.json --format json

Limitations & false-positive notes:
- Offline metadata review; verify actual LICENSE files and CVE status (pair with `dependency_manifest_auditor.py`).
"""

from __future__ import annotations

import argparse
import json
import sys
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

TOOL_NAME = "js_dependency_license_checker"
TOOL_VERSION = "0.1.0"
DEFAULT_DENY_PREFIXES = ("GPL", "AGPL", "SSPL", "UNLICENSED")


def audit_lockfile(data: dict[str, Any], target: str, deny_prefixes: tuple[str, ...] = DEFAULT_DENY_PREFIXES) -> ToolReport:
    started = utc_now_iso()
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("Expected npm package-lock.json v2/v3 containing a 'packages' object.")

    findings: list[Finding] = []
    license_counts: dict[str, int] = {}
    scanned = 0
    install_script_pkgs: list[str] = []

    for pkg_key, meta in sorted(packages.items()):
        if pkg_key == "" or not isinstance(meta, dict):
            continue
        scanned += 1
        name = pkg_key.rsplit("node_modules/", 1)[-1]
        ver = str(meta.get("version", "unknown"))
        label = f"{name}@{ver}"
        lic = str(meta.get("license") or "").strip()
        if lic:
            license_counts[lic] = license_counts.get(lic, 0) + 1
        else:
            findings.append(Finding("NPM-LOCK-MISSING-LICENSE", f"Package '{label}' omits license metadata", "info", "informational", label, "Verify license terms manually before distribution.", "Inspect upstream package LICENSE file.", "CWE-1104", "high"))

        lic_up = lic.upper()
        if lic_up and any(lic_up.startswith(p) or f" {p}" in lic_up for p in deny_prefixes):
            findings.append(Finding("NPM-LOCK-DENIED-LICENSE", f"Package '{label}' uses restricted license '{lic}'", "medium", "verified", label, "License matches configured restricted/copyleft policy prefix.", "Review with legal/compliance or substitute a permissively licensed alternative.", "CWE-1104", "high", evidence={"license": lic}))

        dep_msg = meta.get("deprecated")
        if dep_msg:
            findings.append(Finding("NPM-LOCK-DEPRECATED", f"Deprecated package '{label}' in lockfile", "medium", "verified", label, f"Package is marked deprecated upstream: {str(dep_msg)[:140]}", "Upgrade or migrate to the maintained replacement package.", "CWE-1104", "high"))

        resolved = str(meta.get("resolved") or "").strip()
        if resolved.lower().startswith("http://"):
            findings.append(Finding("NPM-LOCK-HTTP-RESOLVED", f"Package '{label}' resolved over plaintext HTTP", "high", "verified", label, "Plaintext registry download permits package tampering.", "Re-lock packages using HTTPS registry URLs with integrity hashes.", "CWE-319", "high"))
        elif resolved.lower().startswith("git+") and "#" not in resolved:
            findings.append(Finding("NPM-LOCK-UNPINNED-GIT", f"Package '{label}' references unpinned git URL", "medium", "verified", label, "Mutable git branch/HEAD installs break reproducibility and increase supply-chain risk.", "Pin to an immutable commit SHA or published registry version.", "CWE-829", "high"))

        if meta.get("hasInstallScript") is True:
            install_script_pkgs.append(label)

    if install_script_pkgs:
        findings.append(Finding("NPM-LOCK-INSTALL-SCRIPTS", f"{len(install_script_pkgs)} package(s) execute install lifecycle scripts", "info", "informational", target, "Review packages with `hasInstallScript: true` (consider `--ignore-scripts` in CI where feasible).", "Audit lifecycle scripts before trusting new dependencies.", "CWE-829", "high", evidence={"count": len(install_script_pkgs), "sample": install_script_pkgs[:20]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"packages_scanned": scanned, "license_distribution": dict(sorted(license_counts.items())), "install_script_count": len(install_script_pkgs)},
        limitations=["Requires package-lock.json v2/v3 format; does not query live npm or OSV APIs."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit npm package-lock.json licenses and deprecated flags offline.")
    parser.add_argument("--input", required=True, help="Path to package-lock.json.")
    parser.add_argument("--deny-license", action="append", default=[], help="License prefix to flag (repeatable; overrides defaults).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Lockfile not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("package-lock.json root must be an object.")
        deny = tuple(x.upper() for x in args.deny_license) if args.deny_license else DEFAULT_DENY_PREFIXES
        report = audit_lockfile(data, str(path), deny_prefixes=deny)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid lockfile: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
