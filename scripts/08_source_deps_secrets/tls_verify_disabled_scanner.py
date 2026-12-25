#!/usr/bin/env python3
"""Scan source code and config files for disabled TLS certificate verification (CWE-295).

Uses Python AST for `.py` files (avoiding string/comment false positives) and comment-aware
patterns across JS/TS, Go, Java/Kotlin, PHP, Ruby, C#, shell/CI, and config files to detect:
- Python: `verify=False`, `ssl._create_unverified_context()`, `CERT_NONE`, `check_hostname=False`
- JS/TS: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`
- Go: `InsecureSkipVerify: true`
- PHP/cURL: `CURLOPT_SSL_VERIFYPEER => false/0`, `CURLOPT_SSL_VERIFYHOST => 0`, `curl -k/--insecure`
- Ruby: `OpenSSL::SSL::VERIFY_NONE`
- Java/Kotlin: `ALLOW_ALL_HOSTNAME_VERIFIER`, `NoopHostnameVerifier`, `checkServerTrusted` empty stub hints
- C#/.NET: `ServerCertificateCustomValidationCallback => ... => true`

Usage example:
    python3 scripts/08_source_deps_secrets/tls_verify_disabled_scanner.py \
        --input ./src --format json --fail-on-findings

Limitations & false-positive notes:
- Test/dev fixtures are downgraded to low severity/confidence; verify production build tags and env configs.
- Does not trace indirect boolean flags (e.g., `verify=config.tls_verify` where `tls_verify` defaults to False).
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "tls_verify_disabled_scanner"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt",
    ".php", ".rb", ".cs", ".sh", ".bash", ".yaml", ".yml", ".json", ".toml",
    ".ini", ".cfg", ".env", ".properties", ".conf",
}
MAX_FILE_BYTES = 1_500_000

TEXT_RULES: list[tuple[str, re.Pattern[str], str, str, str]] = [
    (
        "TLS-NODE-REJECT-UNAUTH-FALSE",
        re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
        "high",
        "Node.js TLS rejectUnauthorized disabled",
        "Remove 'rejectUnauthorized: false' and configure a trusted CA bundle via 'ca' option.",
    ),
    (
        "TLS-NODE-ENV-DISABLE",
        re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0['\"]?"),
        "critical",
        "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification process-wide",
        "Unset NODE_TLS_REJECT_UNAUTHORIZED and install proper CA certificates via NODE_EXTRA_CA_CERTS.",
    ),
    (
        "TLS-GO-INSECURE-SKIP-VERIFY",
        re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
        "high",
        "Go tls.Config InsecureSkipVerify set to true",
        "Set InsecureSkipVerify: false and supply RootCAs for private/internal CAs.",
    ),
    (
        "TLS-PHP-CURL-VERIFYPEER",
        re.compile(r"CURLOPT_SSL_VERIFYPEER\s*(?:=>|,)\s*(?:false|0)\b", re.I),
        "high",
        "PHP cURL CURLOPT_SSL_VERIFYPEER disabled",
        "Set CURLOPT_SSL_VERIFYPEER to true and point CURLOPT_CAINFO to a valid CA bundle.",
    ),
    (
        "TLS-PHP-CURL-VERIFYHOST",
        re.compile(r"CURLOPT_SSL_VERIFYHOST\s*(?:=>|,)\s*(?:false|0)\b", re.I),
        "high",
        "PHP cURL CURLOPT_SSL_VERIFYHOST disabled",
        "Set CURLOPT_SSL_VERIFYHOST to 2 (strict hostname verification).",
    ),
    (
        "TLS-RUBY-VERIFY-NONE",
        re.compile(r"OpenSSL::SSL::VERIFY_NONE\b"),
        "high",
        "Ruby OpenSSL verification set to VERIFY_NONE",
        "Use OpenSSL::SSL::VERIFY_PEER with a trusted certificate store.",
    ),
    (
        "TLS-JAVA-NOOP-VERIFIER",
        re.compile(r"\b(ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllCerts|TrustAllX509TrustManager)\b"),
        "high",
        "Java/Kotlin permissive hostname verifier or trust-all manager",
        "Use the default JVM TrustManager and hostname verifier; load internal CAs into a TrustStore.",
    ),
    (
        "TLS-DOTNET-BYPASS-CALLBACK",
        re.compile(r"ServerCertificate(?:Custom)?ValidationCallback\s*=\s*.*=>\s*true\b"),
        "high",
        ".NET ServerCertificateValidationCallback unconditionally returns true",
        "Remove the permissive callback or validate the certificate chain/thumbprint explicitly.",
    ),
    (
        "TLS-CURL-INSECURE-FLAG",
        re.compile(r"\bcurl\s+(?:[^\n#]*\s)?(?:-k\b|--insecure\b)"),
        "medium",
        "curl command invoked with --insecure / -k",
        "Remove -k/--insecure and pass --cacert for internal Certificate Authorities.",
    ),
    (
        "TLS-PYTHON-ENV-DISABLE",
        re.compile(r"\b(?:PYTHONHTTPSVERIFY\s*=\s*['\"]?0|CURL_CA_BUNDLE\s*=\s*['\"]{2}|REQUESTS_CA_BUNDLE\s*=\s*['\"]{2})"),
        "high",
        "Environment variable disables TLS CA verification",
        "Do not blank CA bundle variables or set PYTHONHTTPSVERIFY=0; specify a valid CA bundle path.",
    ),
]


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        item for item in sorted(path.rglob("*"))
        if not any(part in SKIP_DIRS for part in item.parts)
        and item.is_file() and (item.suffix.lower() in SCAN_EXTS or item.name.startswith(".env"))
    ]


def _is_test_path(path: Path) -> bool:
    low = {p.lower() for p in path.parts}
    return bool(low & {"test", "tests", "__tests__", "spec", "fixtures"}) or path.name.lower().startswith("test_")


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("#", "//", "/*", "*"))


def _scan_python_ast(content: str, rel_target: str, is_test: bool) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings

    def add(rule_id: str, line_no: int, title: str, sev: str, desc: str, rem: str) -> None:
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity="low" if is_test and sev in ("high", "critical") else sev,
                status="potential" if is_test else "verified",
                target=f"{rel_target}:{line_no}",
                description=desc,
                remediation=rem,
                cwe="CWE-295",
                confidence="low" if is_test else "high",
                evidence={"line": line_no},
                false_positive_notes="Located in test/fixture file." if is_test else "",
            )
        )

    for node in ast.walk(tree):
        # verify=False keyword argument on HTTP client calls (requests, httpx, etc.)
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    add(
                        "TLS-PY-VERIFY-FALSE",
                        node.lineno,
                        "HTTP client call sets verify=False",
                        "high",
                        "Disabling TLS certificate verification enables man-in-the-middle interception.",
                        "Remove verify=False or pass a trusted CA bundle path to verify='/path/to/ca.pem'.",
                    )
            if isinstance(node.func, ast.Attribute) and node.func.attr == "_create_unverified_context":
                add(
                    "TLS-PY-UNVERIFIED-CONTEXT",
                    node.lineno,
                    "ssl._create_unverified_context() disables certificate checks",
                    "high",
                    "Creates an SSLContext that skips certificate chain and hostname verification.",
                    "Use ssl.create_default_context() with cafile=... if trusting a private CA.",
                )
        # verify_mode = ssl.CERT_NONE or check_hostname = False
        if isinstance(node, ast.Assign):
            targets = [t.attr if isinstance(t, ast.Attribute) else (t.id if isinstance(t, ast.Name) else "") for t in node.targets]
            if "verify_mode" in targets:
                if (isinstance(node.value, ast.Attribute) and node.value.attr == "CERT_NONE") or (isinstance(node.value, ast.Name) and node.value.id == "CERT_NONE"):
                    add(
                        "TLS-PY-CERT-NONE",
                        node.lineno,
                        "SSL verify_mode set to CERT_NONE",
                        "high",
                        "CERT_NONE bypasses server certificate validation.",
                        "Set verify_mode = ssl.CERT_REQUIRED and load trusted CA roots.",
                    )
            if "check_hostname" in targets and isinstance(node.value, ast.Constant) and node.value.value is False:
                add(
                    "TLS-PY-CHECK-HOSTNAME-FALSE",
                    node.lineno,
                    "SSL check_hostname disabled (False)",
                    "high",
                    "Disabling hostname verification lets any valid certificate impersonate the target host.",
                    "Keep check_hostname = True (default in ssl.create_default_context()).",
                )
    return findings


def scan_text(content: str, rel_target: str, suffix: str, is_test: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if suffix == ".py":
        findings.extend(_scan_python_ast(content, rel_target, is_test))
    seen: set[tuple[str, int]] = set()
    for idx, line in enumerate(content.splitlines(), 1):
        if _is_comment(line):
            continue
        for rule_id, pat, sev, title, rem in TEXT_RULES:
            # Skip Python AST duplicates if regex hits inside .py (except env disables)
            if suffix == ".py" and rule_id not in ("TLS-PYTHON-ENV-DISABLE", "TLS-NODE-ENV-DISABLE", "TLS-CURL-INSECURE-FLAG"):
                continue
            if pat.search(line) and (rule_id, idx) not in seen:
                seen.add((rule_id, idx))
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity="low" if is_test and sev in ("high", "critical") else sev,
                        status="potential",
                        target=f"{rel_target}:{idx}",
                        description=f"Detected disabled TLS verification pattern '{rule_id}' on line {idx}.",
                        remediation=rem,
                        cwe="CWE-295",
                        confidence="low" if is_test else "high",
                        evidence={"line": idx, "rule": rule_id},
                        false_positive_notes="Located in test/fixture file; confirm production config keeps TLS verification enabled." if is_test else "Verify whether scoped strictly to local unit tests or build-tagged dev tools.",
                    )
                )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    skipped_large = 0
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(text, rel, fpath.suffix.lower(), is_test=_is_test_path(fpath)))
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files) - skipped_large,
            "skipped_large_files": skipped_large,
        },
        limitations=[
            "Does not resolve indirect variables or runtime feature flags toggling TLS verification.",
            "Java multi-line empty checkServerTrusted() methods require AST/bytecode tools for complete coverage.",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan source/config files for disabled TLS certificate verification (CWE-295).")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
