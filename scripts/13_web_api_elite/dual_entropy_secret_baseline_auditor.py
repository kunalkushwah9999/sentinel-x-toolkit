#!/usr/bin/env python3
"""Dual-mode Base64/Hex high-entropy + keyword secret auditor with baseline diffing (redacted).

Original implementation informed by the plugin architecture of `Yelp/detect-secrets`
(Apache-2.0 — no code copied):
- Separate Shannon entropy thresholds for Base64 strings (default 4.5) and Hex strings (default 3.0)
- Keyword assignment detector (`api_key`, `secret`, `token`, `password`, `client_secret`)
- Honors explicit inline `pragma: allowlist secret` / `sentinelx:ignore` markers
- Supports `--baseline` JSON fingerprint suppression and `--write-baseline` generation
- STRICTLY redacts every secret value (emits SHA-256 prefix fingerprint + line/type only!)

Usage example:
    python3 scripts/13_web_api_elite/dual_entropy_secret_baseline_auditor.py \
        --input ./src --baseline .secrets.baseline.json --format json --fail-on-findings

Limitations & false-positive notes:
- High-entropy strings such as SRI hashes, UUIDs, git SHAs, or minified JS assets may match;
  use baseline fingerprints for reviewed non-secret values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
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
    atomic_write_text,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "dual_entropy_secret_baseline_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml", ".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".java", ".go", ".rb", ".php"}
IGNORE_RE = re.compile(r"(?:pragma:\s*allowlist\s+secret|sentinelx:\s*ignore)", re.I)
QUOTED_RE = re.compile(r"""['"]([A-Za-z0-9+/=_-]{16,128})['"]""")
HEX_RE = re.compile(r"^[0-9a-fA-F]{20,}$")
B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")
KEYWORD_ASSIGN_RE = re.compile(
    r"""\b([A-Za-z0-9_.-]*(?:api_?key|secret|token|passwd|password|client_?secret|private_?key|access_?key)[A-Za-z0-9_.-]*)\s*[:=]\s*['"]([^'"]{8,128})['"]""",
    re.I,
)
PLACEHOLDER_RE = re.compile(r"^(?:changeme|placeholder|example|dummy|your_|<|{\{|\$|redacted|test_only|xxxx|0000)", re.I)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _fp(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8", errors="ignore")).hexdigest()[:16]


def scan_text(content: str, rel: str, b64_thresh: float, hex_thresh: float) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    seen_line_fp: set[tuple[int, str]] = set()
    for line_no, line in enumerate(content.splitlines(), 1):
        if IGNORE_RE.search(line) or line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        # 1. Keyword assignment check
        for m in KEYWORD_ASSIGN_RE.finditer(line):
            key_name, val = m.group(1), m.group(2)
            if PLACEHOLDER_RE.search(val) or val.startswith(("env.", "process.env", "os.")):
                continue
            fp = _fp(val)
            if (line_no, fp) not in seen_line_fp:
                seen_line_fp.add((line_no, fp))
                hits.append({"rule_id": "DSEC-KEYWORD-ASSIGN", "file": rel, "line": line_no, "fp": fp, "severity": "high", "label": key_name, "entropy": round(_shannon(val), 3)})

        # 2. Dual entropy check (Hex vs Base64)
        for m in QUOTED_RE.finditer(line):
            val = m.group(1)
            if UUID_RE.match(val) or PLACEHOLDER_RE.search(val) or val.startswith(("sha256-", "sha384-", "sha512-")):
                continue
            ent = _shannon(val)
            fp = _fp(val)
            if (line_no, fp) in seen_line_fp:
                continue
            if HEX_RE.match(val) and ent >= hex_thresh:
                seen_line_fp.add((line_no, fp))
                hits.append({"rule_id": "DSEC-HEX-HIGH-ENTROPY", "file": rel, "line": line_no, "fp": fp, "severity": "medium", "label": "hex_literal", "entropy": round(ent, 3)})
            elif B64_RE.match(val) and ent >= b64_thresh and any(c.isdigit() for c in val) and any(c.isalpha() for c in val):
                seen_line_fp.add((line_no, fp))
                hits.append({"rule_id": "DSEC-BASE64-HIGH-ENTROPY", "file": rel, "line": line_no, "fp": fp, "severity": "medium", "label": "base64_literal", "entropy": round(ent, 3)})
    return hits


def audit_path(
    target_path: Path,
    baseline_fps: set[str],
    *,
    b64_thresh: float = 4.5,
    hex_thresh: float = 3.0,
) -> tuple[ToolReport, list[dict[str, Any]]]:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env"))
    ]
    all_hits: list[dict[str, Any]] = []
    errors: list[str] = []
    for fp in files:
        try:
            if fp.stat().st_size > 1_500_000:
                continue
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            all_hits.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel, b64_thresh, hex_thresh))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")

    suppressed = 0
    findings: list[Finding] = []
    for h in all_hits:
        if h["fp"] in baseline_fps:
            suppressed += 1
            continue
        findings.append(
            Finding(
                rule_id=h["rule_id"],
                title=f"Potential secret ({h['label']}, H={h['entropy']}) redacted",
                severity=h["severity"],
                status="potential",
                target=f"{h['file']}:{h['line']}",
                description="Candidate secret matched dual-entropy/keyword triage (raw value strictly redacted).",
                remediation="Rotate if real and store in a secrets manager; otherwise add fingerprint to baseline after review.",
                cwe="CWE-798",
                confidence="medium",
                evidence={"sha256_prefix": h["fp"], "entropy": h["entropy"], "value_redacted": True},
                false_positive_notes="Hashes, SRI digests, or synthetic fixture tokens can trigger entropy checks.",
            )
        )

    report = ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files),
            "total_candidates": len(all_hits),
            "baselined_suppressed": suppressed,
            "new_findings": len(findings),
            "values_redacted": True,
        },
        limitations=["Never echoes matched raw secrets; baseline tracks SHA-256 prefixes only."],
        errors=errors,
    )
    return report, all_hits


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Dual-entropy (Base64/Hex) + keyword secret scanner with baseline diffing.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
    parser.add_argument("--baseline", help="Optional baseline JSON file containing reviewed SHA-256 prefixes.")
    parser.add_argument("--write-baseline", help="Optional output path to write a redacted baseline JSON.")
    parser.add_argument("--base64-threshold", type=float, default=4.5)
    parser.add_argument("--hex-threshold", type=float, default=3.0)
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
        baseline_fps: set[str] = set()
        if args.baseline:
            bdata = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            baseline_fps = {str(x) for x in (bdata.get("fingerprints") or [])}
        report, hits = audit_path(target, baseline_fps, b64_thresh=args.base64_threshold, hex_thresh=args.hex_threshold)
        if args.write_baseline:
            payload = {"tool": TOOL_NAME, "fingerprints": sorted({h["fp"] for h in hits})}
            atomic_write_text(args.write_baseline, json.dumps(payload, indent=2) + "\n")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
