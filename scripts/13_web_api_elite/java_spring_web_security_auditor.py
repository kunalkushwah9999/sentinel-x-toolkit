#!/usr/bin/env python3
"""Static Java / Spring Boot web & API security auditor (CWE-502/89/918/200).

Inspects `.java`, `.kt`, `.properties`, `.yaml`, `.yml` files for high-impact Spring/Java flaws:
- Unsafe Java deserialization: `ObjectInputStream.readObject()`, `XMLDecoder`
- Wildcard CORS: `@CrossOrigin(origins = "*")` / `allowedOrigins("*")`
- Dynamic `JdbcTemplate.query` / `Statement.execute` string concatenation (SQLi risk)
- OS command sinks: `Runtime.getRuntime().exec(` / `ProcessBuilder(` with non-constant args
- Outbound `RestTemplate` / `WebClient` SSRF review hints on dynamic URL inputs
- Spring Boot Actuator exposing all endpoints (`management.endpoints.web.exposure.include=*`)

Usage example:
    python3 scripts/13_web_api_elite/java_spring_web_security_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static pattern scan only; zero exploit payloads or live network calls.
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

TOOL_NAME = "java_spring_web_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "target", "build", ".gradle", "__pycache__", "node_modules"}
SCAN_EXTS = {".java", ".kt", ".properties", ".yaml", ".yml"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("JAVA-UNSAFE-DESER", "critical", "CWE-502", re.compile(r"\b(?:ObjectInputStream|XMLDecoder|readObject\s*\()"), "Unsafe Java deserialization primitive detected", "Avoid Java native deserialization on untrusted data; use JSON/Protobuf with strict allowlisted ObjectInputFilter."),
    ("JAVA-SPRING-CORS-WILDCARD", "high", "CWE-942", re.compile(r"""(?:@CrossOrigin\s*\([^)]*['"]\*['"]|@CrossOrigin\s*$|allowedOrigins\s*\(\s*['"]\*['"]\s*\))"""), "Spring CORS allows wildcard origins", "Specify explicit trusted HTTPS origins in `@CrossOrigin` / `CorsConfiguration`."),
    ("JAVA-SQL-CONCAT", "high", "CWE-89", re.compile(r"""(?:jdbcTemplate\.(?:query|update|execute)|createQuery|executeQuery)\s*\([^;\n]*\+"""), "Dynamic SQL string concatenation in Java query API", "Use parameterized queries (`?`, `:param`, or Criteria API)."),
    ("JAVA-CMD-EXEC", "high", "CWE-78", re.compile(r"""(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\("""), "OS command execution primitive in Java web service", "Avoid shelling out; if required, pass fixed argv arrays with strict allowlisted arguments."),
    ("JAVA-REST-TEMPLATE-DYNAMIC", "medium", "CWE-918", re.compile(r"""(?:restTemplate\.(?:getForObject|getForEntity|exchange)|webClient\.get\(\)\.uri)\s*\([^"'\n)]+"""), "Outbound HTTP client invoked with non-literal URL (SSRF review)", "Validate target scheme, hostname allowlist, and resolved IP (block loopback/private/metadata ranges) before fetching."),
    ("SPRING-ACTUATOR-EXPOSE-ALL", "high", "CWE-200", re.compile(r"""management\.endpoints\.web\.exposure\.include\s*[:=]\s*['"]?\*['"]?"""), "Spring Boot Actuator exposes all web endpoints ('*')", "Expose only required endpoints (e.g., `health,info`) behind internal network/auth controls."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*", "#")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"Java/Spring security pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source/config scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Java / Spring Boot web security auditor.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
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
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
