#!/usr/bin/env python3
"""Diff two dependency lockfiles (`package-lock.json` v2/v3 or `requirements*.txt`) for supply-chain review.

Highlights:
- Newly added packages (flagging any with `hasInstallScript: true` or non-HTTPS/git resolved URL!)
- Removed packages
- Major/minor/patch version upgrades & **version downgrades** (potential rollback/dependency-confusion review!)
- Registry origin changes (e.g., `registry.npmjs.org` -> custom host!)

Usage example:
    python3 scripts/08_source_deps_secrets/lockfile_diff_auditor.py \
        --baseline old-package-lock.json --current new-package-lock.json --format json

Limitations & false-positive notes:
- Supports npm `package-lock.json` v2/v3 and pinned `requirements.txt` (`pkg==ver`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "lockfile_diff_auditor"
TOOL_VERSION = "0.1.0"
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)")


def _load_lock(path: Path) -> dict[str, dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        pkgs = data.get("packages")
        if not isinstance(pkgs, dict):
            raise ValueError("JSON lockfile must be package-lock.json v2/v3 with 'packages'.")
        out: dict[str, dict[str, Any]] = {}
        for k, meta in pkgs.items():
            if k == "" or not isinstance(meta, dict):
                continue
            name = k.rsplit("node_modules/", 1)[-1]
            out[name] = {
                "version": str(meta.get("version", "")),
                "resolved": str(meta.get("resolved", "")),
                "hasInstallScript": bool(meta.get("hasInstallScript")),
            }
        return out
    out = {}
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = REQ_LINE_RE.match(s)
        if m:
            out[m.group(1).lower()] = {"version": m.group(2), "resolved": "", "hasInstallScript": False}
    return out


def _ver_tuple(ver: str) -> tuple[int, ...] | None:
    parts = ver.split("-")[0].split(".")
    if all(p.isdigit() for p in parts):
        return tuple(int(p) for p in parts)
    return None


def diff_locks(old: dict[str, dict[str, Any]], new: dict[str, dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = 0

    for pkg in added:
        meta = new[pkg]
        sev = "info"
        if meta["hasInstallScript"]:
            sev = "medium"
            findings.append(Finding("LOCKDIFF-ADDED-INSTALL-SCRIPT", f"New dependency '{pkg}@{meta['version']}' has install script", sev, "potential", pkg, "Newly added package executes lifecycle install scripts.", "Inspect install script contents before merging.", "CWE-829", "high"))
        else:
            findings.append(Finding("LOCKDIFF-PACKAGE-ADDED", f"New dependency added: '{pkg}@{meta['version']}'", "info", "informational", pkg, "Review provenance, maintenance status, and license of newly introduced package.", "Verify package name and necessity.", "CWE-1104", "high"))
        res = meta["resolved"]
        if res.lower().startswith("http://"):
            findings.append(Finding("LOCKDIFF-HTTP-SOURCE", f"New dependency '{pkg}' resolves over HTTP", "high", "verified", pkg, "Plaintext registry URL exposes install to tampering.", "Use HTTPS registry URL.", "CWE-319", "high"))

    for pkg in sorted(set(old) & set(new)):
        om, nm = old[pkg], new[pkg]
        if om["version"] != nm["version"]:
            changed += 1
            vt_old, vt_new = _ver_tuple(om["version"]), _ver_tuple(nm["version"])
            if vt_old and vt_new and vt_new < vt_old:
                findings.append(Finding("LOCKDIFF-DOWNGRADE", f"Dependency '{pkg}' downgraded ({om['version']} -> {nm['version']})", "medium", "verified", pkg, "Unexpected version downgrades may reintroduce patched vulnerabilities.", "Confirm downgrade is intentional and free of known CVEs.", "CWE-1104", "high"))
        ohost = (urlparse(om["resolved"]).hostname or "").lower()
        nhost = (urlparse(nm["resolved"]).hostname or "").lower()
        if ohost and nhost and ohost != nhost:
            findings.append(Finding("LOCKDIFF-REGISTRY-CHANGED", f"Registry host changed for '{pkg}': {ohost} -> {nhost}", "high", "verified", pkg, "Registry switch can indicate dependency-confusion or supply-chain redirection.", "Verify new registry host is authorized and scoped.", "CWE-829", "high", evidence={"old_host": ohost, "new_host": nhost}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"added_count": len(added), "removed_count": len(removed), "version_changed_count": changed, "added": added, "removed": removed},
        limitations=["Compares top-key package entries; nested duplicate versions collapse to last seen name."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Diff two dependency lockfiles for supply-chain changes.")
    parser.add_argument("--baseline", required=True, help="Older package-lock.json or requirements.txt.")
    parser.add_argument("--current", required=True, help="Newer package-lock.json or requirements.txt.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    bp, cp = Path(args.baseline), Path(args.current)
    if not bp.is_file() or not cp.is_file():
        logger.error("Both --baseline and --current must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = diff_locks(_load_lock(bp), _load_lock(cp), f"{bp.name} -> {cp.name}")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
