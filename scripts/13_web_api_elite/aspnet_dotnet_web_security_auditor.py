#!/usr/bin/env python3
"""Static ASP.NET Core / C# web & API security auditor (CWE-502/89/942/352/489).

Inspects `.cs`, `.config`, and `appsettings*.json` files offline:
- Unsafe .NET deserializers: `BinaryFormatter`, `LosFormatter`, `NetDataContractSerializer`
- EF Core / ADO.NET raw SQL interpolation: `FromSqlRaw($"...")` / `ExecuteSqlRaw($"...")`
- CORS: `.AllowAnyOrigin()` combined with `.AllowCredentials()` (or `SetIsOriginAllowed(_ => true)`)
- Web.config: `<compilation debug="true"` or `<customErrors mode="Off"`
- Disabled cert checks: `ServerCertificateCustomValidationCallback` returning `true`

Usage example:
    python3 scripts/13_web_api_elite/aspnet_dotnet_web_security_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static regex scan only; verify environment-gated startup configs manually.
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

TOOL_NAME = "aspnet_dotnet_web_security_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "bin", "obj", "node_modules", "__pycache__"}
SCAN_EXTS = {".cs", ".config", ".json"}

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("DOTNET-UNSAFE-DESER", "critical", "CWE-502", re.compile(r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|ObjectStateFormatter)\b"), "Unsafe .NET deserialization formatter detected", "Replace with `System.Text.Json` or schema-validated DTOs."),
    ("DOTNET-EF-RAW-SQL-INTERP", "high", "CWE-89", re.compile(r"""\b(?:FromSqlRaw|ExecuteSqlRaw)\s*\(\s*\$"""), "EF Core FromSqlRaw/ExecuteSqlRaw interpolates string directly", "Use `FromSqlInterpolated` / `ExecuteSqlInterpolated` or explicit parameters."),
    ("DOTNET-CORS-ALLOW-ALL-CREDS", "critical", "CWE-942", re.compile(r"""SetIsOriginAllowed\s*\([^)]*=>\s*true\s*\)"""), "ASP.NET CORS SetIsOriginAllowed always returns true", "Validate origin against an explicit trusted HTTPS allowlist."),
    ("DOTNET-TLS-BYPASS", "high", "CWE-295", re.compile(r"""ServerCertificateCustomValidationCallback\s*=\s*[^;\n]*=>\s*true"""), ".NET TLS certificate validation bypassed", "Remove bypass callback; trust internal CAs properly in certificate store."),
    ("DOTNET-DEBUG-COMPILATION", "medium", "CWE-489", re.compile(r"""<compilation[^>]*debug\s*=\s*['"]true['"]""", re.I), "Web.config sets <compilation debug='true'>", "Set `debug='false'` in production builds."),
    ("DOTNET-CUSTOM-ERRORS-OFF", "medium", "CWE-209", re.compile(r"""<customErrors[^>]*mode\s*=\s*['"]Off['"]""", re.I), "Web.config disables customErrors (exposes stack traces)", "Set `<customErrors mode='On'/>` or `'RemoteOnly'`."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    if "AllowAnyOrigin()" in content and "AllowCredentials()" in content:
        findings.append(Finding("DOTNET-CORS-ORIGIN-CREDS", "ASP.NET CORS combines AllowAnyOrigin() with AllowCredentials()", "critical", "potential", rel, "Invalid/permissive CORS policy weakens same-origin isolation.", "Use `.WithOrigins(...)` with explicit HTTPS origins.", "CWE-942", "high"))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{idx}", f"ASP.NET/.NET security pattern '{rule_id}' detected.", rem, cwe, "medium", evidence={"line": idx}))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static ASP.NET/.NET source scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static ASP.NET Core / C# web security auditor.")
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
