#!/usr/bin/env python3
"""Multi-language static XXE (XML External Entity) parser configuration auditor (CWE-611).

Inspects Java, Python, PHP, Node.js, and C# source files for unsafe XML parsing configs:
- Java: `DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory` lacking `disallow-doctype-decl`
- Python: `lxml.etree.XMLParser(resolve_entities=True)` (or `load_dtd=True`)
- PHP: `LIBXML_NOENT` or `libxml_disable_entity_loader(false)`
- Node: `libxmljs.parseXml(..., { noent: true })`
- C#/.NET: `DtdProcessing.Parse`

Usage example:
    python3 scripts/13_web_api_elite/xxe_xml_parser_multi_lang_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; zero XXE payloads generated.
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

TOOL_NAME = "xxe_xml_parser_multi_lang_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "vendor", "target", "build"}
SCAN_EXTS = {".py", ".java", ".kt", ".php", ".js", ".ts", ".cs"}

JAVA_FACTORY_RE = re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(")
JAVA_SAFE_RE = re.compile(r"(?:disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SUPPORT_DTD)")
EXPLICIT_UNSAFE: list[tuple[str, re.Pattern[str], str]] = [
    ("XXE-PYTHON-LXML-ENTITIES", re.compile(r"XMLParser\s*\([^)]*(?:resolve_entities\s*=\s*True|load_dtd\s*=\s*True)"), "Set `resolve_entities=False, no_network=True` or use `defusedxml`."),
    ("XXE-PHP-LIBXML-NOENT", re.compile(r"(?:\bLIBXML_NOENT\b|libxml_disable_entity_loader\s*\(\s*false\s*\))", re.I), "Remove `LIBXML_NOENT` and disable external entity resolution."),
    ("XXE-NODE-LIBXMLJS-NOENT", re.compile(r"\bnoent\s*:\s*true\b", re.I), "Set `noent: false` and disallow DTDs in XML parser options."),
    ("XXE-DOTNET-DTD-PARSE", re.compile(r"\bDtdProcessing\.Parse\b"), "Use `DtdProcessing.Prohibit` and `XmlResolver = null`."),
]


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    if suffix in {".java", ".kt"} and JAVA_FACTORY_RE.search(content) and not JAVA_SAFE_RE.search(content):
        findings.append(Finding("XXE-JAVA-FACTORY-UNHARDENED", "Java XML factory lacks visible disallow-doctype-decl / secure-processing feature", "high", "potential", rel, "Default Java XML parsers may allow DTD/XXE expansion unless hardened (CWE-611).", "Enable `http://apache.org/xml/features/disallow-doctype-decl` and disable external general/parameter entities.", "CWE-611", "medium"))
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, pat, rem in EXPLICIT_UNSAFE:
            if pat.search(line):
                findings.append(Finding(rule_id, f"Unsafe XML external-entity setting ({rule_id})", "high", "potential", f"{rel}:{idx}", "Explicitly enabling external entities or DTD expansion exposes services to XXE (CWE-611).", rem, "CWE-611", "high", evidence={"line": idx}))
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
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, fp.suffix.lower()))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static XML parser config check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Multi-language static XXE parser config auditor.")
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
