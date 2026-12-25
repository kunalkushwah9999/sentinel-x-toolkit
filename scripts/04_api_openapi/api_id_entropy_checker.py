#!/usr/bin/env python3
"""Classify sample API object IDs to assess enumeration and predictability exposure (API1:2023).

Supports TXT (one ID per line) or JSON arrays / `{"ids": [...]}`.
Distinguishes:
- Sequential / low-variance numeric integers (e.g., 1001, 1002, 1003)
- UUIDv1 (time + node/MAC structure — predictable!)
- UUIDv4 (random, ~122 bits entropy) / UUIDv7 (time-ordered prefix + random tail)
- MongoDB-style 24-hex ObjectIds (4-byte timestamp prefix + random/counter)
- Short Base62/hex IDs vs high-entropy opaque tokens (Shannon entropy & effective bit estimate)

Privacy & safety guarantee:
- Redacts raw sample ID values in report findings (emits counts, format classes, and entropy stats).

Usage example:
    python3 scripts/04_api_openapi/api_id_entropy_checker.py --input ids.txt --format json

Limitations & false-positive notes:
- Predictable IDs do NOT prove BOLA/IDOR vulnerabilities; proper server-side ownership checks
  protect sequential IDs just as well as UUIDs (defense-in-depth).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import uuid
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

TOOL_NAME = "api_id_entropy_checker"
TOOL_VERSION = "0.1.0"

OBJECT_ID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
DIGITS_RE = re.compile(r"^\d+$")


def _shannon_entropy(samples: list[str]) -> float:
    joined = "".join(samples)
    if not joined:
        return 0.0
    counts = Counter(joined)
    total = len(joined)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _classify_id(raw: str) -> str:
    s = raw.strip()
    if DIGITS_RE.match(s):
        return "numeric_integer"
    try:
        u = uuid.UUID(s)
        return f"uuid_v{u.version}" if u.version in {1, 2, 3, 4, 5, 6, 7, 8} else "uuid_unknown"
    except ValueError:
        pass
    if OBJECT_ID_RE.match(s):
        # Check whether leading 8 hex chars represent a plausible Unix timestamp (2015..2035)
        ts = int(s[:8], 16)
        if 1_420_070_400 <= ts <= 2_051_222_400:
            return "mongo_objectid_timestamped"
        return "hex_24"
    if HEX_RE.match(s):
        return "hex_opaque" if len(s) >= 32 else "hex_short"
    if len(s) >= 20 and re.match(r"^[A-Za-z0-9_-]+$", s):
        return "opaque_token"
    return "short_or_custom"


def _is_sequential(nums: list[int]) -> tuple[bool, int]:
    if len(nums) < 2:
        return False, 0
    s = sorted(set(nums))
    if len(s) < 2:
        return False, 0
    diffs = [b - a for a, b in zip(s, s[1:])]
    small_steps = sum(1 for d in diffs if 1 <= d <= 10)
    return (small_steps / len(diffs)) >= 0.5, min(diffs)


def analyze_ids(raw_ids: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    cleaned = [x.strip() for x in raw_ids if x and x.strip() and not x.strip().startswith("#")]
    if not cleaned:
        raise ValueError("No sample IDs found in input.")

    counts = Counter(_classify_id(x) for x in cleaned)
    entropy = _shannon_entropy(cleaned)
    avg_len = round(sum(len(x) for x in cleaned) / len(cleaned), 2)
    findings: list[Finding] = []
    dominant_cls, dominant_cnt = counts.most_common(1)[0]

    # Numeric sequentiality check
    nums = [int(x) for x in cleaned if DIGITS_RE.match(x)]
    seq_detected, min_step = _is_sequential(nums)
    if counts["numeric_integer"] > 0:
        if seq_detected:
            findings.append(
                Finding(
                    rule_id="API-ID-SEQUENTIAL-NUMERIC",
                    title=f"Sequential numeric object IDs detected ({counts['numeric_integer']}/{len(cleaned)} samples)",
                    severity="medium",
                    status="potential",
                    target=target,
                    description=(
                        f"Numeric IDs appear closely spaced (min step={min_step}). Sequential IDs make enumeration trivial "
                        "if authorization checks are missing (OWASP API1:2023) and leak business volume."
                    ),
                    remediation="Enforce strict per-object server-side authorization checks and consider opaque random IDs (UUIDv4/CSPRNG) for public APIs.",
                    cwe="CWE-330",
                    confidence="high",
                    evidence={"numeric_count": counts["numeric_integer"], "total_samples": len(cleaned), "min_step": min_step, "raw_ids_redacted": True},
                    false_positive_notes="Predictable IDs are NOT a vulnerability if object-level authorization is rigorously enforced.",
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="API-ID-NUMERIC",
                    title=f"Numeric object IDs observed ({counts['numeric_integer']}/{len(cleaned)} samples)",
                    severity="low",
                    status="informational",
                    target=target,
                    description="Integer IDs are easier to enumerate than high-entropy random identifiers; confirm authorization checks.",
                    remediation="Verify object-level authorization (BOLA) and optionally adopt UUIDv4 or encrypted external IDs.",
                    cwe="CWE-330",
                    confidence="medium",
                    evidence={"numeric_count": counts["numeric_integer"], "raw_ids_redacted": True},
                )
            )

    if counts["uuid_v1"] > 0:
        findings.append(
            Finding(
                rule_id="API-ID-UUID-V1",
                title=f"UUIDv1 identifiers detected ({counts['uuid_v1']} sample(s))",
                severity="medium",
                status="verified",
                target=target,
                description="UUIDv1 embeds timestamp and node/clock components, exposing creation time and making nearby IDs predictable.",
                remediation="Migrate externally exposed IDs to UUIDv4 (random) or CSPRNG opaque tokens.",
                cwe="CWE-330",
                confidence="high",
                evidence={"uuid_v1_count": counts["uuid_v1"], "raw_ids_redacted": True},
            )
        )

    if counts["mongo_objectid_timestamped"] > 0:
        # Check prefix reuse
        prefixes = {x[:8].lower() for x in cleaned if OBJECT_ID_RE.match(x)}
        findings.append(
            Finding(
                rule_id="API-ID-OBJECTID-TIMESTAMPED",
                title=f"Timestamp-prefixed 24-hex ObjectIDs detected ({counts['mongo_objectid_timestamped']} sample(s))",
                severity="low",
                status="potential",
                target=target,
                description="Mongo-style ObjectIDs leak creation timestamps and have predictable leading bytes; verify server-side ownership checks.",
                remediation="Enforce strict BOLA authorization checks; use random opaque IDs if secrecy of creation order matters.",
                cwe="CWE-330",
                confidence="medium",
                evidence={"count": counts["mongo_objectid_timestamped"], "unique_timestamp_prefixes": len(prefixes), "raw_ids_redacted": True},
            )
        )

    if counts["hex_short"] > 0 or (dominant_cls == "short_or_custom" and avg_len < 12):
        findings.append(
            Finding(
                rule_id="API-ID-LOW-LENGTH-ENTROPY",
                title=f"Short/low-length identifiers observed (avg_len={avg_len}, H={entropy} bits/char)",
                severity="low",
                status="potential",
                target=target,
                description="Short identifiers carry limited entropy and may be enumerable when used for unauthenticated links/resources.",
                remediation="Use >= 128 bits of CSPRNG entropy for bearer/share tokens and enforce auth checks on object IDs.",
                cwe="CWE-331",
                confidence="medium",
                evidence={"avg_len": avg_len, "shannon_entropy": entropy, "classes": dict(counts), "raw_ids_redacted": True},
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "sample_count": len(cleaned),
            "unique_count": len(set(cleaned)),
            "dominant_class": dominant_cls,
            "class_counts": dict(counts),
            "avg_length": avg_len,
            "shannon_entropy_bits_per_char": entropy,
            "raw_ids_redacted": True,
        },
        limitations=["Entropy is estimated from provided samples only; does not test runtime authorization or rate limiting."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Classify sample API object IDs for predictability/entropy offline.")
    parser.add_argument("--input", required=True, help="TXT (one ID/line) or JSON array/object file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(text)
            if isinstance(data, list):
                ids = [str(x) for x in data]
            elif isinstance(data, dict) and isinstance(data.get("ids"), list):
                ids = [str(x) for x in data["ids"]]
            else:
                raise ValueError("JSON must be an array of IDs or an object with an 'ids' array.")
        else:
            ids = text.splitlines()
        report = analyze_ids(ids, str(path))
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
