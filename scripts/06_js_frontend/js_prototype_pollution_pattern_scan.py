#!/usr/bin/env python3
"""Statically detect prototype-pollution risk patterns in JavaScript/TypeScript source files.

Checks for:
- Direct `__proto__`, `constructor.prototype`, or `Object.setPrototypeOf` dynamic manipulation
- Dynamic bracket property writes (`target[key] = ...`) inside recursive merge/clone/set helpers
  lacking `__proto__`/`constructor`/`prototype` guards or `Object.create(null)` / `Map`
- `Object.assign({}, JSON.parse(...))` (unsafe when copying parsed `__proto__` keys via merge helpers)
- Deep merge / dot-path setter calls (`_.merge`, `_.defaultsDeep`, `_.set`, `deepmerge`, `extend(true, ...)`)
  with non-literal inputs

Usage example:
    python3 scripts/06_js_frontend/js_prototype_pollution_pattern_scan.py \
        --input ./src --format json --fail-on-findings

Limitations & false-positive notes:
- Regex + window heuristics cannot perform full JS dataflow or taint tracking.
- Always verify whether inputs are attacker-controlled and which library version is installed.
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

TOOL_NAME = "js_prototype_pollution_pattern_scan"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build", "coverage"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
MAX_FILE_BYTES = 1_500_000

PROTO_ACCESS_RE = re.compile(r"\.__proto__\b|\[['\"]__proto__['\"]\]|\bconstructor\.prototype\b|\[['\"]constructor['\"]\]\s*\[['\"]prototype['\"]\]")
PROTO_GUARD_RE = re.compile(
    r"(?:===|!==|==|!=)\s*['\"]__proto__['\"]|['\"]__proto__['\"]\s*(?:===|!==|==|!=)|"
    r"FORBIDDEN_KEYS|DANGEROUS_KEYS|Object\.create\s*\(\s*null\s*\)|new\s+Map\s*\(|"
    r"Object\.hasOwn\b|hasOwnProperty\.call\b|includes\s*\(\s*['\"]__proto__['\"]"
)
MERGE_CALL_RE = re.compile(r"\b(?:_\.|lodash\.)?(merge|mergeWith|defaultsDeep|set|setWith)\s*\(|\bdeepmerge\s*\(|\$\.extend\s*\(\s*true\s*,|\bextend\s*\(\s*true\s*,")
OBJ_ASSIGN_JSON_RE = re.compile(r"Object\.assign\s*\([^)]*JSON\.parse\s*\(")
SET_PROTO_OF_RE = re.compile(r"Object\.setPrototypeOf\s*\(")
DYNAMIC_KEY_WRITE_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=")
LOOP_OR_MERGE_FN_RE = re.compile(r"\b(for\s*\(|while\s*\(|forEach\s*\(|function\s+\w*(?:merge|extend|clone|assign|setPath|deepSet|applyPatch)\w*|const\s+\w*(?:merge|extend|clone|assign|setPath|deepSet|applyPatch)\w*)", re.I)


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    out: list[Path] = []
    for item in sorted(path.rglob("*")):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file() and item.suffix.lower() in SCAN_EXTS and not item.name.endswith(".min.js"):
            out.append(item)
    return out


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith("//") or s.startswith("/*") or s.startswith("*")


def _has_guard_nearby(lines: list[str], idx: int, back: int = 8, fwd: int = 3) -> bool:
    start = max(0, idx - back)
    end = min(len(lines), idx + fwd + 1)
    snippet = "\n".join(lines[start:end])
    # Ignore if __proto__ appears solely as a guard check
    return bool(PROTO_GUARD_RE.search(snippet))


def _is_test_path(path: Path) -> bool:
    low = {p.lower() for p in path.parts}
    return bool(low & {"test", "tests", "__tests__", "spec", "fixtures"}) or ".test." in path.name.lower() or ".spec." in path.name.lower()


def scan_text(content: str, rel_target: str, is_test: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    seen: set[tuple[str, int]] = set()

    def add(rule_id: str, line_no: int, title: str, sev: str, desc: str, rem: str, conf: str, fp: str = "") -> None:
        if (rule_id, line_no) in seen:
            return
        seen.add((rule_id, line_no))
        note = " ".join(p for p in (fp, "Located in test/spec path." if is_test else "") if p)
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity="low" if is_test and sev in ("high", "critical") else sev,
                status="potential",
                target=f"{rel_target}:{line_no}",
                description=desc,
                remediation=rem,
                cwe="CWE-1321",
                confidence="low" if is_test else conf,
                evidence={"line": line_no, "snippet": lines[line_no - 1].strip()[:140]},
                false_positive_notes=note,
            )
        )

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _is_comment(line):
            continue

        # 1. Explicit __proto__ / constructor.prototype mutation or access (skip guard checks)
        if PROTO_ACCESS_RE.search(line):
            if not re.search(r"(?:===|!==|==|!=)\s*['\"]__proto__['\"]|['\"]__proto__['\"]\s*(?:===|!==|==|!=)|includes\s*\(\s*['\"]__proto__['\"]", line):
                add(
                    "JSPP-PROTO-ACCESS",
                    line_no,
                    "Direct '__proto__' or 'constructor.prototype' reference",
                    "high" if "=" in line and "==" not in line else "medium",
                    "Direct access to prototype chain properties can expose or mutate Object.prototype when paired with external input.",
                    "Avoid mutating __proto__ or constructor.prototype; use Object.create(null) or Map for dynamic dictionaries.",
                    "medium",
                    "May be a polyfill or defensive blocklist definition.",
                )

        # 2. Object.setPrototypeOf
        if SET_PROTO_OF_RE.search(line):
            add(
                "JSPP-SET-PROTOTYPE-OF",
                line_no,
                "Object.setPrototypeOf() usage detected",
                "medium",
                "Mutating an object's prototype at runtime can introduce prototype-chain confusion if inputs are untrusted.",
                "Prefer class inheritance or Object.create(proto) with a fixed prototype reference.",
                "medium",
            )

        # 3. Object.assign with JSON.parse
        if OBJ_ASSIGN_JSON_RE.search(line):
            add(
                "JSPP-ASSIGN-JSON-PARSE",
                line_no,
                "Object.assign() consumes JSON.parse() output",
                "low",
                "Direct Object.assign of parsed JSON copies unexpected own properties (schema pollution) and may feed downstream merge helpers.",
                "Validate parsed JSON against an explicit schema (e.g., Zod/Ajv) and pick only allowlisted keys.",
                "medium",
                "Modern JS engines treat Object.assign with JSON.parse '__proto__' safely as a data property unless later deep-merged.",
            )

        # 4. Deep merge / dot-path setter helpers
        m_merge = MERGE_CALL_RE.search(line)
        if m_merge:
            if not _has_guard_nearby(lines, idx, back=5, fwd=2):
                add(
                    "JSPP-UNSAFE-MERGE-HELPER",
                    line_no,
                    f"Deep merge/set helper '{m_merge.group(0).strip()}' warrants prototype-pollution review",
                    "medium",
                    "Recursive merge or dynamic path-setter utilities are frequent CWE-1321 sinks when fed user-controlled objects or key paths.",
                    "Keep lodash/deepmerge updated, validate input schemas, and block '__proto__', 'constructor', and 'prototype' segments.",
                    "medium",
                    "Patched library versions (e.g., lodash >= 4.17.21) block most classic vectors; verify installed version and input source.",
                )

        # 5. Dynamic bracket assignment inside loops or merge/clone/set functions lacking guards
        m_dyn = DYNAMIC_KEY_WRITE_RE.search(line)
        if m_dyn and m_dyn.group(2) not in {"i", "j", "k", "idx", "index"}:
            context_back = "\n".join(lines[max(0, idx - 12):idx + 1])
            if LOOP_OR_MERGE_FN_RE.search(context_back) and not _has_guard_nearby(lines, idx, back=12, fwd=2):
                add(
                    "JSPP-DYNAMIC-KEY-WRITE",
                    line_no,
                    f"Unguarded dynamic property write '{m_dyn.group(1)}[{m_dyn.group(2)}] = ...'",
                    "medium",
                    "Dynamic bracket property assignment in a loop or merge/setter helper lacks an explicit '__proto__'/'constructor'/'prototype' check.",
                    "Reject keys in {'__proto__', 'constructor', 'prototype'} or store key-value pairs in a Map / Object.create(null).",
                    "low",
                    "Safe if the key comes from a trusted static enum or Object.keys() over a server-constructed literal.",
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
            findings.extend(scan_text(text, rel, is_test=_is_test_path(fpath)))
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
            "Does not perform AST taint tracking across module imports or bundled minified JS.",
            "Library version safety must be cross-checked with package-lock.json / dependency audits.",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan JS/TS source for prototype pollution risk patterns (CWE-1321).")
    parser.add_argument("--input", required=True, help="JS/TS file or directory to scan.")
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
