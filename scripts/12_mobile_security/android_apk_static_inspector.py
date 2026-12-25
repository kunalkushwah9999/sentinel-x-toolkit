#!/usr/bin/env python3
"""Zero-extraction static inspector for Android `.apk` / `.aab` archives (stdlib `zipfile`).

Inspects archive contents in memory without writing extracted files to disk:
- Flags Zip-Slip traversal paths inside the package.
- Inventories `classes*.dex`, native libraries (`lib/<abi>/*.so`), ABIs, `assets/`,
  and signing files (`META-INF/*.RSA|DSA|EC`).
- Flags accidentally bundled sensitive/dev files (`.env`, `.jks`, `.keystore`,
  `.p12`, `.pfx`, `.pem`, `.key`, `.sqlite`, `.db`, `.git/`).
- Scans small text assets (`assets/`, `res/raw/`, `*.json`, `*.properties`) for
  hardcoded secret patterns — STRICTLY REDACTING matched values!

Usage example:
    python3 scripts/12_mobile_security/android_apk_static_inspector.py --input app-debug.apk --format json

Limitations & false-positive notes:
- Binary `AndroidManifest.xml` (AXML) and DEX bytecode are not disassembled here;
  pair with `android_manifest_auditor.py` after decoding the manifest.
- Public Firebase config values inside `google-services.json` may trigger review notes.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import zipfile
from pathlib import Path, PurePosixPath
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

TOOL_NAME = "android_apk_static_inspector"
TOOL_VERSION = "0.1.0"

SENSITIVE_FILE_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[^/]+)?|.*\.jks|.*\.keystore|.*\.p12|.*\.pfx|.*\.pem|.*\.key|.*\.sqlite3?|.*\.db|id_rsa|id_ed25519|\.git/.*)$",
    re.IGNORECASE,
)
TEXT_SCAN_RE = re.compile(r"^(?:assets|res/raw)/.*\.(?:json|xml|txt|properties|conf|cfg|env|js|yaml|yml)$", re.IGNORECASE)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("GITHUB_TOKEN", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,})\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("GENERIC_SECRET_KV", re.compile(r"""(?i)\b(?:client_?secret|api_?secret|private_?key|db_?password)\b\s*[:=]\s*["']([^"'\s]{16,})["']""")),
)


def _fp(val: str) -> str:
    return f"<redacted len={len(val)} sha256_prefix={hashlib.sha256(val.encode('utf-8', 'ignore')).hexdigest()[:10]}>"


def inspect_apk(path: Path) -> ToolReport:
    started = utc_now_iso()
    if not zipfile.is_zipfile(path):
        raise ValueError(f"File is not a valid ZIP/APK/AAB archive: {path}")

    findings: list[Finding] = []
    dex_files: list[str] = []
    abis: set[str] = set()
    native_libs: list[str] = []
    has_v1_sig = False
    has_manifest = False
    member_count = 0

    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            member_count += 1
            name = info.filename
            if ".." in PurePosixPath(name.replace("\\", "/")).parts or name.startswith("/"):
                findings.append(
                    Finding(
                        rule_id="APK-ZIPSLIP-PATH",
                        title=f"Unsafe path entry inside archive: '{name[:80]}'",
                        severity="high",
                        status="verified",
                        target=f"{path}::{name[:120]}",
                        description="Archive entry contains path traversal or absolute path.",
                        remediation="Inspect build tooling and reject unsafe entries before extracting.",
                        cwe="CWE-22",
                        confidence="high",
                    )
                )
            if name == "AndroidManifest.xml" or name == "base/manifest/AndroidManifest.xml":
                has_manifest = True
            if re.match(r"^(?:base/dex/)?classes\d*\.dex$", name):
                dex_files.append(name)
            m_so = re.match(r"^(?:base/)?lib/([^/]+)/([^/]+\.so)$", name)
            if m_so:
                abis.add(m_so.group(1))
                native_libs.append(name)
            if re.match(r"^META-INF/.*\.(?:RSA|DSA|EC)$", name, re.IGNORECASE):
                has_v1_sig = True

            if SENSITIVE_FILE_RE.search(name):
                findings.append(
                    Finding(
                        rule_id="APK-BUNDLED-SENSITIVE-FILE",
                        title=f"Sensitive/development file bundled inside APK: '{name}'",
                        severity="high",
                        status="potential",
                        target=f"{path}::{name}",
                        description="Keystores, private keys, `.env`, DB dumps, or `.git/` files should never ship inside mobile binaries.",
                        remediation="Remove the file from build assets and rotate any exposed credentials/keys.",
                        cwe="CWE-312",
                        confidence="high",
                    )
                )

            if TEXT_SCAN_RE.match(name) and info.file_size <= 512_000:
                text = zf.read(info).decode("utf-8", errors="ignore")
                for label, pat in SECRET_PATTERNS:
                    for match in pat.finditer(text):
                        cand = match.group(1)
                        if any(p in cand.lower() for p in ("example", "placeholder", "your_", "dummy")):
                            continue
                        findings.append(
                            Finding(
                                rule_id=f"APK-ASSET-SECRET-{label}",
                                title=f"Potential hardcoded secret ({label}) in asset '{name}'",
                                severity="high" if label != "GENERIC_SECRET_KV" else "medium",
                                status="potential",
                                target=f"{path}::{name}",
                                description=f"Matched pattern; value strictly redacted ({_fp(cand)}).",
                                remediation="Never ship private secrets in mobile binaries; broker access through a backend API.",
                                cwe="CWE-798",
                                confidence="medium",
                            )
                        )

    if not has_manifest:
        findings.append(
            Finding(
                rule_id="APK-MISSING-MANIFEST",
                title="AndroidManifest.xml not found at expected APK/AAB root",
                severity="info",
                status="verified",
                target=str(path),
                description="Archive lacks `AndroidManifest.xml` (or `base/manifest/AndroidManifest.xml`).",
                remediation="Verify the input file is a complete APK or AAB package.",
                confidence="high",
            )
        )
    if not has_v1_sig:
        findings.append(
            Finding(
                rule_id="APK-NO-V1-META-INF-SIG",
                title="No v1 JAR signature files in META-INF (may still use v2/v3 APK Signing Block)",
                severity="info",
                status="potential",
                target=str(path),
                description="Verify APK Signing Scheme v2/v3/v4 separately with `apksigner verify`.",
                remediation="Confirm package is signed with APK Signature Scheme v2+ before distribution.",
                confidence="medium",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "member_count": member_count,
            "dex_count": len(dex_files),
            "abis": sorted(abis),
            "native_lib_count": len(native_libs),
            "has_manifest": has_manifest,
            "has_v1_meta_inf_signature": has_v1_sig,
        },
        limitations=[
            "Zero-extraction inspection; binary AXML manifest and DEX bytecode require decoding for deeper analysis.",
            "Does not cryptographically verify APK Signing Scheme v2/v3 blocks.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect Android APK/AAB packages offline without extracting.")
    parser.add_argument("--input", required=True, help="Path to .apk or .aab file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("APK/AAB file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = inspect_apk(path)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, zipfile.BadZipFile) as exc:
        logger.error("Invalid APK/AAB archive: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
