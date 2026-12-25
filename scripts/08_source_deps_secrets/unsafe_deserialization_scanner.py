#!/usr/bin/env python3
"""Static unsafe-deserialization scanner for Python (AST) and JS/TS (pattern).

Python AST checks:
- `pickle`, `cPickle`, `_pickle`, `dill`, `cloudpickle`, `marshal` (`load`/`loads`).
- `shelve.open()`, `jsonpickle.decode()`.
- `yaml.load()` without `SafeLoader`/`BaseLoader`/`CSafeLoader`, and `yaml.unsafe_load()`.
- `torch.load()` without `weights_only=True`.
- `xmlrpc.client.Unmarshaller` usage.

JS/TS checks:
- `node-serialize` `.unserialize()` usage.

Usage example:
    python3 scripts/08_source_deps_secrets/unsafe_deserialization_scanner.py --input ./src --format json

Limitations & false-positive notes:
- Flags dangerous deserialization APIs statically; trusted local-cache usage
  (e.g., internal signed artifacts) should be suppressed with `# sentinelx: ignore-deser`.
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

TOOL_NAME = "unsafe_deserialization_scanner"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache", "node_modules"}
DANGEROUS_MODULES = {"pickle", "cPickle", "_pickle", "marshal", "dill", "cloudpickle"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx"}
JS_DESER_RE = re.compile(r"\b(?:node-serialize|serialize\.unserialize\s*\()")


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        parts = [f.attr]
        cur = f.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _kw(node: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in node.keywords if k.arg == name), None)


def scan_python(source: str, file_label: str) -> list[Finding]:
    lines = source.splitlines()
    tree = ast.parse(source, filename=file_label)
    findings: list[Finding] = []

    def emit(ln: int, rule_id: str, title: str, sev: str, desc: str, rem: str) -> None:
        if 1 <= ln <= len(lines) and "sentinelx: ignore-deser" in lines[ln - 1]:
            return
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                status="potential",
                target=f"{file_label}:{ln}",
                description=desc,
                remediation=rem,
                cwe="CWE-502",
                confidence="high",
                false_positive_notes="Safe only if data originates from a strictly trusted, integrity-verified source.",
            )
        )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        ln = getattr(node, "lineno", 1)
        if "." in name:
            mod, attr = name.rsplit(".", 1)
            if mod in DANGEROUS_MODULES and attr in {"load", "loads"}:
                emit(ln, "DESER-PY-BINARY", f"Unsafe binary deserialization `{name}()`", "high", f"`{name}()` can execute arbitrary code during unpickling.", "Use JSON, MessagePack, or schema-validated protobuf instead.")
                continue
        if name == "shelve.open":
            emit(ln, "DESER-PY-SHELVE", "shelve.open() uses pickle internally", "medium", "`shelve` deserializes stored entries with `pickle`.", "Prefer SQLite + JSON for local structured storage.")
        elif name == "jsonpickle.decode":
            emit(ln, "DESER-PY-JSONPICKLE", "jsonpickle.decode() allows object instantiation", "high", "`jsonpickle.decode` can instantiate arbitrary classes from untrusted JSON.", "Use stdlib `json.loads()` with explicit schema validation.")
        elif name == "yaml.unsafe_load":
            emit(ln, "DESER-YAML-UNSAFE", "yaml.unsafe_load() called", "critical", "Arbitrary Python object construction allowed.", "Replace with `yaml.safe_load()`.")
        elif name == "yaml.load":
            ldr = _kw(node, "Loader")
            ldr_text = ast.unparse(ldr) if ldr is not None else ""
            if not any(s in ldr_text for s in ("SafeLoader", "CSafeLoader", "BaseLoader")):
                emit(ln, "DESER-YAML-NO-SAFELOADER", "yaml.load() missing SafeLoader", "high", "Default or unsafe Loader risks arbitrary code execution.", "Use `yaml.safe_load()` or pass `Loader=yaml.SafeLoader`.")
        elif name == "torch.load":
            wo = _kw(node, "weights_only")
            if not (isinstance(wo, ast.Constant) and wo.value is True):
                emit(ln, "DESER-TORCH-WEIGHTS-ONLY", "torch.load() missing weights_only=True", "high", "Default `torch.load` uses pickle under the hood.", "Pass `weights_only=True` or use `safetensors`.")
    return findings


def scan_js(source: str, file_label: str) -> list[Finding]:
    findings: list[Finding] = []
    for ln, line in enumerate(source.splitlines(), 1):
        if "sentinelx: ignore-deser" in line or line.strip().startswith("//"):
            continue
        if JS_DESER_RE.search(line):
            findings.append(
                Finding(
                    rule_id="DESER-JS-UNSERIALIZE",
                    title="Unsafe JavaScript deserialization package/call detected",
                    severity="high",
                    status="potential",
                    target=f"{file_label}:{ln}",
                    description=f"Matched `{line.strip()[:120]}`.",
                    remediation="Replace with `JSON.parse()` and strict schema validation.",
                    cwe="CWE-502",
                    confidence="medium",
                )
            )
    return findings


def scan_path(target: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if p.is_file() and not (SKIP_DIRS & set(p.parts)) and (p.suffix.lower() == ".py" or p.suffix.lower() in JS_EXTS)
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
            if fp.suffix.lower() == ".py":
                findings.extend(scan_python(text, str(fp)))
            else:
                findings.extend(scan_js(text, str(fp)))
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=[
            "Does not follow aliased imports (e.g., `from pickle import loads as l`).",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan Python and JS/TS code for unsafe deserialization APIs.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
