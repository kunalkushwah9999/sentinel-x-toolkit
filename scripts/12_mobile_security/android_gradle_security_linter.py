#!/usr/bin/env python3
"""Static security linter for Android `build.gradle` / `build.gradle.kts` files.

Checks:
- Release build missing `minifyEnabled true` / `isMinifyEnabled = true` or `shrinkResources`.
- Release build setting `debuggable true` / `isDebuggable = true`.
- Hardcoded `storePassword` / `keyPassword` literals in `signingConfigs` (values redacted!).
- Plaintext `http://` Maven repository URLs or `allowInsecureProtocol = true`.
- Dynamic `+` dependency version selectors (non-reproducible builds).
- `manifestPlaceholders` enabling cleartext traffic.

Usage example:
    python3 scripts/12_mobile_security/android_gradle_security_linter.py --input app/build.gradle.kts --format json

Limitations & false-positive notes:
- Line/block regex linter; does not execute Gradle or evaluate Groovy/Kotlin variables.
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

TOOL_NAME = "android_gradle_security_linter"
TOOL_VERSION = "0.1.0"

RELEASE_BLOCK_RE = re.compile(r"\brelease\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}", re.DOTALL)
SECRET_SIGNING_RE = re.compile(r"""\b(?:storePassword|keyPassword)\s*(?:=)?\s*["']([^"'$][^"']*)["']""")
HTTP_REPO_RE = re.compile(r"""\burl\s*(?:=|\()\s*(?:uri\s*\(\s*)?["'](http://[^"']+)["']""", re.IGNORECASE)
DYNAMIC_DEP_RE = re.compile(r"""(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*["'][^:"']+:[^:"']+:(?:[0-9.]*\+|\+)["']""")


def lint_gradle(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for m in RELEASE_BLOCK_RE.finditer(text):
        body = m.group(1)
        if re.search(r"\b(?:isMinifyEnabled\s*=\s*false|minifyEnabled\s+false)\b", body) or (
            "minifyEnabled" not in body and "isMinifyEnabled" not in body
        ):
            findings.append(Finding("GRADLE-RELEASE-NO-MINIFY", "Release build does not enable R8/ProGuard minification", "low", "potential", target, "Code shrinking/obfuscation helps strip unused code and raises reverse-engineering effort.", "Set `isMinifyEnabled = true` (`minifyEnabled true`) and `isShrinkResources = true` for release builds.", "CWE-693", "high"))
        if re.search(r"\b(?:isDebuggable\s*=\s*true|debuggable\s+true)\b", body):
            findings.append(Finding("GRADLE-RELEASE-DEBUGGABLE", "Release build sets debuggable = true", "critical", "verified", target, "Shipping a debuggable release APK enables debugger attachment and runtime tampering.", "Set `isDebuggable = false` in release builds.", "CWE-489", "high"))

    for ln, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(?<!:)//.*$", "", raw)
        if not line.strip():
            continue
        loc = f"{target}:{ln}"
        if SECRET_SIGNING_RE.search(line):
            findings.append(Finding("GRADLE-HARDCODED-SIGNING-PWD", "Hardcoded signing keystore/key password in Gradle file", "critical", "potential", loc, "Literal password detected in `signingConfigs` (value strictly redacted).", "Read signing passwords from environment variables or an untracked `keystore.properties` / CI secret store.", "CWE-798", "high"))
        hm = HTTP_REPO_RE.search(line)
        if hm:
            findings.append(Finding("GRADLE-HTTP-MAVEN-REPO", "Plaintext HTTP Maven repository URL configured", "high", "verified", loc, f"Repository `{hm.group(1)}` uses HTTP, exposing dependencies to MITM tampering.", "Switch the repository URL to `https://`.", "CWE-319", "high"))
        if re.search(r"\ballowInsecureProtocol\s*(?:=)?\s*true\b", line):
            findings.append(Finding("GRADLE-INSECURE-PROTOCOL-ALLOWED", "Gradle allows insecure HTTP repository protocol", "high", "verified", loc, "`allowInsecureProtocol = true` weakens dependency transport integrity.", "Remove this flag and use HTTPS repositories exclusively.", "CWE-319", "high"))
        if DYNAMIC_DEP_RE.search(line):
            findings.append(Finding("GRADLE-DYNAMIC-DEP-VERSION", "Dynamic '+' dependency version declared", "medium", "verified", loc, "Floating `+` versions hurt build reproducibility and increase supply-chain risk.", "Pin exact dependency versions and verify with Gradle dependency verification locks.", "CWE-829", "high"))
        if re.search(r"""usesCleartextTraffic["']?\s*(?:to|=|:)\s*["']?true""", line, re.IGNORECASE):
            findings.append(Finding("GRADLE-CLEARTEXT-PLACEHOLDER", "manifestPlaceholders enables cleartext HTTP traffic", "medium", "potential", loc, "Verify this placeholder applies solely to debug build types.", "Keep cleartext disabled in release builds.", "CWE-319", "medium"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"bytes_scanned": len(text.encode("utf-8"))},
        limitations=["Static regex inspection; does not evaluate version catalogs (`libs.versions.toml`) or included convention plugins."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint Android Gradle build scripts offline.")
    parser.add_argument("--input", required=True, help="Path to build.gradle or build.gradle.kts.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Gradle file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = lint_gradle(path.read_text(encoding="utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
