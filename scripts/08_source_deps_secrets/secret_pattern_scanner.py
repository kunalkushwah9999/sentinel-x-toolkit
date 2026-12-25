#!/usr/bin/env python3
"""Static secret pattern scanner for local source/config directories.

Safety & privacy guarantee:
- NEVER emits raw secret values to stdout, stderr, or JSON reports.
- Only outputs redacted preview markers, SHA-256 prefix fingerprint, line, and
  entropy metrics so findings can be triaged without exposing secrets.

Usage example:
    python3 scripts/08_source_deps_secrets/secret_pattern_scanner.py --input ./src --format json

Limitations & false-positive notes:
- Pattern and entropy heuristics can match mock keys, test fixtures, or public
  identifiers. Use `# sentinelx: ignore-secret` inline comments or `--exclude-dir`.
- Does not verify whether detected credentials are active (zero network calls).
"""

from __future__ import annotations

import argparse
import hashlib
import math
import re
import sys
from collections import Counter
from pathlib import Path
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

TOOL_NAME = "secret_pattern_scanner"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache", "dist", "build"}
PLACEHOLDER_WORDS = ("example", "placeholder", "changeme", "your_", "dummy", "sample", "redacted", "xxxx", "<", ">", "test_key", "fake_")

RULES: tuple[tuple[str, str, str, re.Pattern[str], float], ...] = (
    ("SEC-AWS-ACCESS-KEY", "Potential AWS access key ID", "high", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 3.0),
    ("SEC-GITHUB-TOKEN", "Potential GitHub personal/fine-grained token", "critical", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"), 3.5),
    ("SEC-SLACK-TOKEN", "Potential Slack token", "high", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{20,})\b"), 3.0),
    ("SEC-PRIVATE-KEY", "Private cryptographic key header present", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"), 0.0),
    ("SEC-GENERIC-ASSIGN", "Potential hardcoded secret/token assignment", "medium", re.compile(r"""(?i)\b(?:api_?key|secret_?key|access_?token|client_?secret|auth_?token|password|db_?password)\b\s*[:=]\s*["']([^"'\s]{16,})["']"""), 3.4),
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    return any(tok in low for tok in PLACEHOLDER_WORDS)


def _redact(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"<redacted len={len(secret)} sha256_prefix={digest}>"


def _is_binary(sample: bytes) -> bool:
    return b"\x00" in sample[:2048]


def scan_text(text: str, source_file: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if "sentinelx: ignore-secret" in line:
            continue
        for rule_id, title, severity, pattern, min_entropy in RULES:
            for match in pattern.finditer(line):
                candidate = match.group(1)
                if rule_id != "SEC-PRIVATE-KEY" and _is_placeholder(candidate):
                    continue
                entropy = _shannon_entropy(candidate)
                if entropy < min_entropy:
                    continue
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        status="potential",
                        target=f"{source_file}:{line_no}",
                        description=f"Matched {rule_id}; value redacted ({_redact(candidate)}).",
                        remediation="Remove the secret from source control, rotate it immediately if real, and load via a secret manager or env var.",
                        cwe="CWE-798",
                        confidence="high" if rule_id != "SEC-GENERIC-ASSIGN" else "medium",
                        evidence={
                            "line": line_no,
                            "column": match.start(1) + 1,
                            "entropy": round(entropy, 2),
                            "fingerprint": _redact(candidate),
                        },
                        false_positive_notes="May be a synthetic fixture or non-secret high-entropy identifier.",
                    )
                )
    return findings


def scan_target(target_path: Path, exclude_dirs: set[str], max_bytes: int = 2_000_000) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    files_scanned = 0
    files_skipped = 0

    if target_path.is_file():
        candidates = [target_path]
    else:
        candidates = []
        for item in sorted(target_path.rglob("*")):
            if any(part in exclude_dirs for part in item.parts):
                continue
            if item.is_file():
                candidates.append(item)

    for fp in candidates:
        try:
            if fp.stat().st_size > max_bytes:
                files_skipped += 1
                continue
            raw = fp.read_bytes()
            if _is_binary(raw):
                files_skipped += 1
                continue
            text = raw.decode("utf-8", errors="ignore")
            files_scanned += 1
            findings.extend(scan_text(text, str(fp)))
        except OSError:
            files_skipped += 1

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": files_scanned, "files_skipped": files_skipped},
        limitations=[
            "Scans working-tree files only; does not inspect git commit history.",
            "Does not perform live credential validation.",
            "Raw secrets are strictly redacted in all output.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan local files for hardcoded secret patterns (redacted output).")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
    parser.add_argument("--exclude-dir", action="append", default=[], help="Additional directory names to exclude.")
    parser.add_argument("--max-bytes", type=int, default=2_000_000, help="Skip files larger than this byte limit.")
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
        excludes = SKIP_DIRS | set(args.exclude_dir)
        report = scan_target(target, excludes, max_bytes=args.max_bytes)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
