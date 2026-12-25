#!/usr/bin/env python3
"""Static OWASP MASVS security scanner for Android (Kotlin/Java) and iOS (Swift/Obj-C) source code.

Android checks (`.kt`, `.java`):
- `WebView` `setJavaScriptEnabled(true)`, `addJavascriptInterface`, `setAllowFileAccessFromFileURLs(true)`.
- `ALLOW_ALL_HOSTNAME_VERIFIER`, `onReceivedSslError` calling `handler.proceed()`.
- `MODE_WORLD_READABLE` / `MODE_WORLD_WRITEABLE`.
- `AES/ECB` cipher mode, `java.util.Random` (weak RNG hint), `Log.d`/`Log.i` of secret-like vars.

iOS checks (`.swift`, `.m`, `.mm`):
- Deprecated `UIWebView` usage.
- `kSecAttrAccessibleAlways` keychain class.
- `CC_MD5` / `CC_SHA1` weak hashes.
- `UserDefaults` storing secret-like key names.
- `URLCredential(trust:)` permissive TLS challenge bypass hint.

Usage example:
    python3 scripts/12_mobile_security/mobile_source_security_scanner.py --input ./mobile_src --format json

Limitations & false-positive notes:
- Pattern-based static review; never reports confirmed exploitability without manual
  verification (suppress reviewed lines with `sentinelx: ignore-mobile`).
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

TOOL_NAME = "mobile_source_security_scanner"
TOOL_VERSION = "0.1.0"
ANDROID_EXTS = {".kt", ".kts", ".java"}
IOS_EXTS = {".swift", ".m", ".mm"}
SKIP_DIRS = {".git", "build", "DerivedData", "Pods", "node_modules"}

ANDROID_RULES: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    ("MOB-AND-WEBVIEW-JS", "Android WebView enables JavaScript", "medium", "CWE-79", re.compile(r"\b(?:setJavaScriptEnabled\s*\(\s*true\s*\)|javaScriptEnabled\s*=\s*true)")),
    ("MOB-AND-JS-BRIDGE", "WebView addJavascriptInterface() bridge exposed", "high", "CWE-749", re.compile(r"\baddJavascriptInterface\s*\(")),
    ("MOB-AND-WEBVIEW-FILE", "WebView allows file URL cross-access", "high", "CWE-926", re.compile(r"\b(?:setAllowFileAccessFromFileURLs|setAllowUniversalAccessFromFileURLs)\s*\(\s*true\s*\)|\ballow(?:File|Universal)AccessFromFileURLs\s*=\s*true")),
    ("MOB-AND-SSL-PROCEED", "WebView SSL error handler calls proceed() (ignores cert errors)", "critical", "CWE-295", re.compile(r"\bhandler\??\.proceed\s*\(")),
    ("MOB-AND-HOSTNAME-ALL", "Permissive ALLOW_ALL_HOSTNAME_VERIFIER used", "critical", "CWE-297", re.compile(r"\bALLOW_ALL_HOSTNAME_VERIFIER\b")),
    ("MOB-AND-WORLD-MODE", "World-readable/writable storage mode used", "high", "CWE-732", re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b")),
    ("MOB-AND-AES-ECB", "Weak AES/ECB cipher mode configured", "high", "CWE-327", re.compile(r"""AES/ECB/""")),
    ("MOB-AND-LOG-SECRET", "Sensitive-looking variable logged via Android Log.*", "medium", "CWE-532", re.compile(r"""\bLog\.(?:d|i|v|w|e)\s*\([^)]*\b(?:password|passwd|token|secret|apiKey|jwt|ssn)\b""", re.IGNORECASE)),
)

IOS_RULES: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    ("MOB-IOS-UIWEBVIEW", "Deprecated UIWebView referenced", "medium", "CWE-1104", re.compile(r"\bUIWebView\b")),
    ("MOB-IOS-KEYCHAIN-ALWAYS", "Insecure kSecAttrAccessibleAlways keychain protection", "high", "CWE-312", re.compile(r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b")),
    ("MOB-IOS-WEAK-HASH", "Weak hash function (CC_MD5 / CC_SHA1) used", "medium", "CWE-327", re.compile(r"\bCC_(?:MD5|SHA1)\s*\(")),
    ("MOB-IOS-USERDEFAULTS-SECRET", "Secret-like key saved in UserDefaults instead of Keychain", "high", "CWE-922", re.compile(r"""UserDefaults\.standard\.set\s*\([^,]+,\s*forKey\s*:\s*["'][^"']*(?:token|password|secret|jwt|api_?key)[^"']*["']""", re.IGNORECASE)),
    ("MOB-IOS-TLS-TRUST-BYPASS", "Custom URLCredential(trust:) handler warrants pinning/TLS review", "medium", "CWE-295", re.compile(r"\bURLCredential\s*\(\s*trust\s*:")),
)


def scan_file(fp: Path) -> list[Finding]:
    ext = fp.suffix.lower()
    rules = ANDROID_RULES if ext in ANDROID_EXTS else IOS_RULES
    findings: list[Finding] = []
    for ln, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")) or "sentinelx: ignore-mobile" in line:
            continue
        for rule_id, title, sev, cwe, pat in rules:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        status="potential",
                        target=f"{fp}:{ln}",
                        description=f"Matched `{stripped[:140]}`.",
                        remediation="Remediate according to OWASP MASVS guidance (TLS validation, Keychain/Keystore, safe WebView settings, AEAD crypto).",
                        cwe=cwe,
                        confidence="high" if sev == "critical" else "medium",
                        false_positive_notes="Static pattern match; review surrounding validation logic.",
                    )
                )
    return findings


def scan_path(target: Path) -> ToolReport:
    started = utc_now_iso()
    allowed = ANDROID_EXTS | IOS_EXTS
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if p.is_file() and p.suffix.lower() in allowed and not (SKIP_DIRS & set(p.parts))
    ]
    findings: list[Finding] = []
    for fp in files:
        findings.extend(scan_file(fp))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Regex-based multi-language scan lacks full Kotlin/Swift AST taint analysis."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static OWASP MASVS source scanner for Android and iOS.")
    parser.add_argument("--input", required=True, help="Mobile source file or directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    try:
        report = scan_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
