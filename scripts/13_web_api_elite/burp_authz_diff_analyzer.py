#!/usr/bin/env python3
"""Offline A-vs-B authorization response diff analyzer for BOLA/IDOR/BFLA review.

Compare two (or three: owner A, other authorized test user B, optional unauthenticated C)
**offline** captured HTTP response files obtained from **authorized test accounts with synthetic data**!

Privacy & safety guarantee:
- NEVER echoes raw response values, emails, tokens, or PII — outputs ONLY structural JSON
  key paths, status codes, byte lengths, Jaccard key similarity, and exact value-match booleans!
- Performs zero network requests and never attempts unauthorized replay.

Usage example:
    python3 scripts/13_web_api_elite/burp_authz_diff_analyzer.py \
        --owner resp_a.txt --other resp_b.txt --unauth resp_unauth.txt --format json --fail-on-findings

Limitations & false-positive notes:
- Public resources intentionally readable across users/unauth will show identical status/keys;
  verify whether the endpoint protects private/tenant-scoped data (CWE-639 / CWE-862).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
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

TOOL_NAME = "burp_authz_diff_analyzer"
TOOL_VERSION = "0.1.0"
SENSITIVE_KEYS = re.compile(r"(email|phone|address|ssn|token|secret|password|hash|role|admin|balance|invoice|order|card|iban|tenant|org_?id|user_?id|owner|key)", re.I)


def _parse_response(raw: str) -> dict[str, Any]:
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    head_lines = parts[0].splitlines()
    body = parts[1] if len(parts) > 1 else ""
    status = 0
    if head_lines:
        toks = head_lines[0].split()
        if len(toks) >= 2 and toks[1].isdigit():
            status = int(toks[1])
    flat_keys: dict[str, Any] = {}
    is_json = False
    if body.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(body)
            is_json = True
            _flatten(obj, "", flat_keys)
        except json.JSONDecodeError:
            pass
    return {"status": status, "body_bytes": len(body.encode("utf-8", errors="ignore")), "is_json": is_json, "flat": flat_keys}


def _flatten(obj: Any, prefix: str, out: dict[str, Any], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                _flatten(v, full, out, depth + 1)
            else:
                out[full] = v
    elif isinstance(obj, list):
        out[f"{prefix}[]__len"] = len(obj)
        if obj and isinstance(obj[0], (dict, list)):
            _flatten(obj[0], f"{prefix}[0]", out, depth + 1)


def _compare_pair(owner: dict[str, Any], probe: dict[str, Any], label: str) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    ok_keys = set(owner["flat"].keys())
    pr_keys = set(probe["flat"].keys())
    union = ok_keys | pr_keys
    shared = ok_keys & pr_keys
    jaccard = round(len(shared) / len(union), 3) if union else (1.0 if owner["body_bytes"] == probe["body_bytes"] else 0.0)
    matching_val_keys = sorted(k for k in shared if owner["flat"][k] == probe["flat"][k] and owner["flat"][k] not in (None, "", True, False))
    matching_sensitive_keys = [k for k in matching_val_keys if SENSITIVE_KEYS.search(k)]
    len_ratio = round(min(owner["body_bytes"], probe["body_bytes"]) / max(owner["body_bytes"], probe["body_bytes"], 1), 3)

    metrics = {
        "probe_role": label,
        "owner_status": owner["status"],
        "probe_status": probe["status"],
        "owner_bytes": owner["body_bytes"],
        "probe_bytes": probe["body_bytes"],
        "length_ratio": len_ratio,
        "key_jaccard_similarity": jaccard,
        "shared_key_count": len(shared),
        "identical_value_key_count": len(matching_val_keys),
        "matching_sensitive_key_names": matching_sensitive_keys[:20],
        "raw_values_redacted": True,
    }

    if 200 <= owner["status"] < 300 and 200 <= probe["status"] < 300:
        if matching_sensitive_keys:
            findings.append(
                Finding(
                    rule_id="AUTHZ-DIFF-UNAUTH-EXPOSURE" if label == "unauthenticated" else "AUTHZ-DIFF-BOLA-INDICATOR",
                    title=f"{label} response matches owner's sensitive JSON fields (redacted)",
                    severity="high" if label == "unauthenticated" else "high",
                    status="potential",
                    target=label,
                    description=(
                        f"Both owner (HTTP {owner['status']}) and {label} (HTTP {probe['status']}) received identical values "
                        f"for {len(matching_sensitive_keys)} sensitive-named field(s) (key Jaccard={jaccard}; raw values redacted)."
                    ),
                    remediation="Verify server-side authentication and per-object/tenant ownership enforcement (OWASP API1/API5:2023).",
                    cwe="CWE-306" if label == "unauthenticated" else "CWE-639",
                    confidence="medium",
                    evidence=metrics,
                    false_positive_notes="Shared public/catalog data intentionally identical across accounts triggers this; confirm data belongs strictly to Account A.",
                )
            )
        elif jaccard >= 0.8 and len_ratio >= 0.85 and len(matching_val_keys) > 0:
            findings.append(
                Finding(
                    rule_id="AUTHZ-DIFF-SIMILAR-SUCCESS",
                    title=f"{label} received structurally similar HTTP {probe['status']} response (Jaccard={jaccard})",
                    severity="medium",
                    status="potential",
                    target=label,
                    description=f"Response status, body size ratio ({len_ratio}), and JSON schema closely match owner's response; review manually for missing access control.",
                    remediation="Confirm object-level/function-level authorization rejects unauthorized reads/writes with HTTP 403/404.",
                    cwe="CWE-862",
                    confidence="low",
                    evidence=metrics,
                    false_positive_notes="Public endpoints or generic error envelopes returning 200 OK can match structurally.",
                )
            )
    elif 200 <= owner["status"] < 300 and probe["status"] in {401, 403, 404}:
        metrics["access_control_observation"] = "properly_rejected"
    return metrics, findings


def analyze_authz(owner_raw: str, other_raw: str | None, unauth_raw: str | None, target: str) -> ToolReport:
    started = utc_now_iso()
    owner = _parse_response(owner_raw)
    findings: list[Finding] = []
    comparisons: list[dict[str, Any]] = []

    if other_raw is not None:
        m, fl = _compare_pair(owner, _parse_response(other_raw), "other_user")
        comparisons.append(m)
        findings.extend(fl)
    if unauth_raw is not None:
        m, fl = _compare_pair(owner, _parse_response(unauth_raw), "unauthenticated")
        comparisons.append(m)
        findings.extend(fl)

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-burp-diff",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"comparisons": comparisons, "raw_values_redacted": True},
        limitations=["Compares pre-captured authorized test responses only; never sends network traffic or prints private values."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compare authorized A vs B vs unauth HTTP responses offline for BOLA/BFLA review.")
    parser.add_argument("--owner", required=True, help="Raw HTTP response capture for authorized owner (Account A).")
    parser.add_argument("--other", help="Raw HTTP response capture for second test account (Account B).")
    parser.add_argument("--unauth", help="Raw HTTP response capture without authentication.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    if not args.other and not args.unauth:
        logger.error("Provide --other and/or --unauth to compare against --owner.")
        return EXIT_INPUT_ERROR
    try:
        owner_t = Path(args.owner).read_text(encoding="utf-8")
        other_t = Path(args.other).read_text(encoding="utf-8") if args.other else None
        unauth_t = Path(args.unauth).read_text(encoding="utf-8") if args.unauth else None
        report = analyze_authz(owner_t, other_t, unauth_t, args.owner)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (FileNotFoundError, OSError) as exc:
        logger.error("File error: %s", exc)
        return EXIT_INPUT_ERROR if isinstance(exc, FileNotFoundError) else EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
