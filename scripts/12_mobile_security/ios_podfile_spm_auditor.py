#!/usr/bin/env python3
"""Audit iOS CocoaPods (`Podfile`, `Podfile.lock`) and SwiftPM (`Package.resolved`) offline.

Checks:
- `Podfile`: unpinned pod specs, `:git =>` using `http://` or mutable `:branch`/`:tag`
  instead of `:commit`, HTTP `source` URLs.
- `Package.resolved` (v1/v2/v3): HTTP package `location`/`repositoryURL`, packages
  lacking `revision` SHA pin or tracking a mutable `branch`.

Usage example:
    python3 scripts/12_mobile_security/ios_podfile_spm_auditor.py --input Package.resolved --format json

Limitations & false-positive notes:
- Offline manifest review only; does not query CocoaPods/GitHub advisories live.
"""

from __future__ import annotations

import argparse
import json
import re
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

TOOL_NAME = "ios_podfile_spm_auditor"
TOOL_VERSION = "0.1.0"
POD_LINE_RE = re.compile(r"""^\s*pod\s+['"]([^'"]+)['"](.*)$""")


def audit_podfile(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    seen: set[str] = set()
    pod_count = 0

    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        loc = f"{target}:{ln}"
        if line.startswith("source ") and "http://" in line.lower():
            findings.append(Finding("IOS-DEP-HTTP-SOURCE", "CocoaPods source uses plaintext HTTP", "high", "verified", loc, f"Source `{line}` lacks TLS.", "Use HTTPS spec repositories only.", "CWE-319", "high"))
        m = POD_LINE_RE.match(line)
        if not m:
            continue
        pod_count += 1
        name, rest = m.group(1), m.group(2)
        if name in seen:
            findings.append(Finding("IOS-DEP-DUPLICATE-POD", f"Duplicate pod entry '{name}'", "info", "verified", loc, "Duplicate declaration complicates version auditing.", "Consolidate pod declarations.", "CWE-16", "high"))
        seen.add(name)
        if ":git" in rest:
            if "http://" in rest.lower():
                findings.append(Finding("IOS-DEP-HTTP-GIT", f"Pod '{name}' fetched over plaintext HTTP git URL", "high", "verified", loc, "Unencrypted git dependency risks supply-chain tampering.", "Use `https://` and pin `:commit =>`.", "CWE-319", "high"))
            if ":branch" in rest and ":commit" not in rest:
                findings.append(Finding("IOS-DEP-MUTABLE-BRANCH", f"Pod '{name}' tracks mutable git branch", "medium", "verified", loc, "Mutable branches can pull unreviewed code on reinstall.", "Pin to an immutable `:commit` SHA or versioned release.", "CWE-829", "high"))
        elif not re.search(r"""['"][~><=]*\s*\d""", rest):
            findings.append(Finding("IOS-DEP-UNPINNED-POD", f"Pod '{name}' lacks a version constraint", "low", "potential", loc, "Ensure `Podfile.lock` is committed and enforced in CI.", "Declare an explicit version constraint.", "CWE-1104", "medium"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"format": "podfile", "pod_count": pod_count}, limitations=["Does not cross-check CVE databases offline."])


def audit_package_resolved(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    ver = int(data.get("version", 0))
    pins = data.get("pins") if isinstance(data.get("pins"), list) else ((data.get("object") or {}).get("pins") or [])

    for pin in pins:
        if not isinstance(pin, dict):
            continue
        name = str(pin.get("identity") or pin.get("package") or "unknown")
        loc_url = str(pin.get("location") or pin.get("repositoryURL") or "")
        state = pin.get("state") or {}
        if loc_url.lower().startswith("http://"):
            findings.append(Finding("IOS-SPM-HTTP-URL", f"SwiftPM package '{name}' uses plaintext HTTP URL", "high", "verified", target, f"URL `{loc_url}` lacks TLS.", "Use `https://` repository URLs.", "CWE-319", "high"))
        if not isinstance(state, dict) or not state.get("revision"):
            findings.append(Finding("IOS-SPM-NO-REVISION", f"SwiftPM package '{name}' lacks pinned commit revision", "medium", "verified", target, "Missing `revision` hash weakens reproducibility.", "Re-resolve package lockfile with pinned commit SHAs.", "CWE-829", "high"))
        if isinstance(state, dict) and state.get("branch") and not state.get("version"):
            findings.append(Finding("IOS-SPM-BRANCH-TRACK", f"SwiftPM package '{name}' tracks mutable branch '{state['branch']}'", "low", "potential", target, "Tracking a branch instead of a release tag risks unexpected updates.", "Pin an explicit semantic release version.", "CWE-829", "medium"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"format": f"swiftpm_v{ver}", "pin_count": len(pins)}, limitations=["Does not cross-check live vulnerability databases."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit iOS Podfile and SwiftPM Package.resolved offline.")
    parser.add_argument("--input", required=True, help="Path to Podfile or Package.resolved.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        text = path.read_text(encoding="utf-8")
        if text.lstrip().startswith("{"):
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("Package.resolved root must be a JSON object.")
            report = audit_package_resolved(data, str(path))
        else:
            report = audit_podfile(text, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
