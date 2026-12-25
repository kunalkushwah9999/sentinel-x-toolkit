#!/usr/bin/env python3
"""Audit Android ProGuard / R8 rule files (`proguard-rules.pro`) offline.

Checks:
- `-dontobfuscate`, `-dontshrink`, `-dontoptimize`, `-ignorewarnings`.
- Overly broad `-keep class ** { *; }` rules defeating obfuscation/shrinking.
- Missing `-assumenosideeffects` rule to strip `android.util.Log` debug calls in release.

Usage example:
    python3 scripts/12_mobile_security/android_proguard_rules_auditor.py --input proguard-rules.pro --format json

Limitations & false-positive notes:
- Library consumer rules sometimes legitimately disable specific warnings; review context.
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

TOOL_NAME = "android_proguard_rules_auditor"
TOOL_VERSION = "0.1.0"


def audit_proguard(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    strips_logs = False

    if re.search(r"-assumenosideeffects\s+class\s+android\.util\.Log\b", text):
        strips_logs = True

    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        loc = f"{target}:{ln}"
        low = line.lower()
        if low.startswith("-dontobfuscate"):
            findings.append(Finding("PROGUARD-DONTOBFUSCATE", "ProGuard/R8 disables obfuscation (-dontobfuscate)", "low", "verified", loc, "Disabling obfuscation keeps all class/method names intact in release builds.", "Remove `-dontobfuscate` for production releases and store mapping files privately.", "CWE-693", "high"))
        elif low.startswith("-dontshrink"):
            findings.append(Finding("PROGUARD-DONTSHRINK", "ProGuard/R8 disables shrinking (-dontshrink)", "info", "verified", loc, "Unused code and dead debug branches stay inside the APK.", "Remove `-dontshrink` to minimize attack surface.", "CWE-16", "high"))
        elif low.startswith("-dontoptimize"):
            findings.append(Finding("PROGUARD-DONTOPTIMIZE", "ProGuard/R8 disables optimization (-dontoptimize)", "info", "verified", loc, "Disabling optimization prevents `-assumenosideeffects` log stripping.", "Enable R8 full optimization where compatible.", "CWE-16", "high"))
        elif low.startswith("-ignorewarnings"):
            findings.append(Finding("PROGUARD-IGNOREWARNINGS", "ProGuard/R8 suppresses build warnings (-ignorewarnings)", "low", "verified", loc, "Hides missing class/rule issues that can cause runtime failures.", "Fix root warnings instead of ignoring globally.", "CWE-16", "medium"))
        elif re.match(r"^-keep(?:names)?\s+class\s+\*\*(?:\s*\{\s*\*\s*;\s*\})?", line):
            findings.append(Finding("PROGUARD-BROAD-KEEP", "Overly broad `-keep class **` rule", "medium", "verified", loc, "Keeping all packages/members negates shrinking and obfuscation.", "Scope `-keep` rules narrowly to reflection/serialization entry points.", "CWE-693", "high"))

    if not strips_logs:
        findings.append(Finding("PROGUARD-NO-LOG-STRIPPING", "No `-assumenosideeffects` rule found to strip android.util.Log", "info", "potential", target, "Debug/verbose log statements may remain active in release builds.", "Strip `Log.v/d/i` via `-assumenosideeffects class android.util.Log` or avoid logging sensitive data.", "CWE-532", "medium"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"strips_android_logs": strips_logs},
        limitations=["Does not merge transitive library `consumer-rules.pro` files."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Android ProGuard/R8 rules offline.")
    parser.add_argument("--input", required=True, help="Path to proguard-rules.pro file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("ProGuard rules file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_proguard(path.read_text(encoding="utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
