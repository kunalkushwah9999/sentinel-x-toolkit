#!/usr/bin/env python3
"""Audit API key inventory CSV/JSON exports for stale, expired, unscoped, or unrotated keys.

Privacy & safety guarantee:
- NEVER echoes raw key values/prefixes/secrets if accidentally present in input columns
  (`key`, `api_key`, `secret`, `token`, `value`). Uses only `id`/`name`/`owner`/`created_at`/
  `last_used_at`/`expires_at`/`scopes`/`status`.

Usage example:
    python3 scripts/05_auth_session/api_key_lifecycle_auditor.py \
        --input keys.csv --max-age-days 90 --unused-days 60 --format json

Limitations & false-positive notes:
- Service accounts intentionally using long-lived keys should be documented in rotation exception lists.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from datetime import datetime, timezone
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

TOOL_NAME = "api_key_lifecycle_auditor"
TOOL_VERSION = "0.1.0"
SECRET_COLS = {"key", "api_key", "secret", "token", "value", "raw_key"}


def _parse_dt(raw: Any) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _load_records(path: Path) -> tuple[list[dict[str, Any]], bool]:
    text = path.read_text(encoding="utf-8")
    had_secret_col = False
    if path.suffix.lower() == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        rows: list[dict[str, Any]] = []
        for r in reader:
            cleaned: dict[str, Any] = {}
            for k, v in r.items():
                kl = (k or "").strip().lower()
                if kl in SECRET_COLS:
                    if v and v.strip():
                        had_secret_col = True
                    continue
                cleaned[kl] = v
            rows.append(cleaned)
        return rows, had_secret_col
    data = json.loads(text)
    raw_list = data.get("keys") if isinstance(data, dict) else data
    if not isinstance(raw_list, list):
        raise ValueError("JSON must be an array of key records or {'keys': [...]}.")
    rows = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        cleaned = {}
        for k, v in item.items():
            kl = str(k).lower()
            if kl in SECRET_COLS:
                if v:
                    had_secret_col = True
                continue
            cleaned[kl] = v
        rows.append(cleaned)
    return rows, had_secret_col


def audit_keys(
    records: list[dict[str, Any]],
    target: str,
    *,
    max_age_days: int = 90,
    unused_days: int = 60,
    now: datetime | None = None,
    had_secret_col: bool = False,
) -> ToolReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []

    if had_secret_col:
        findings.append(Finding("APIKEY-INVENTORY-CONTAINS-RAW-SECRET", "API key inventory file includes raw key/secret column (redacted)", "high", "verified", target, "Key metadata exports must never store plaintext API key material.", "Strip raw secret fields before exporting inventory CSV/JSON and rotate exposed keys.", "CWE-312", "high"))

    for idx, rec in enumerate(records, 1):
        kid = str(rec.get("id") or rec.get("name") or f"key-{idx}")
        status = str(rec.get("status", "active")).strip().lower()
        if status in {"revoked", "deleted", "disabled", "inactive"}:
            continue

        created = _parse_dt(rec.get("created_at") or rec.get("rotated_at"))
        last_used = _parse_dt(rec.get("last_used_at"))
        expires = _parse_dt(rec.get("expires_at"))
        raw_scopes = rec.get("scopes")
        if isinstance(raw_scopes, str):
            scopes = [s.strip() for s in raw_scopes.replace(";", ",").split(",") if s.strip()]
        elif isinstance(raw_scopes, list):
            scopes = [str(s).strip() for s in raw_scopes if str(s).strip()]
        else:
            scopes = []

        if not expires:
            findings.append(Finding("APIKEY-NO-EXPIRY", f"Active API key '{kid}' has no expiration date", "medium", "verified", kid, "Non-expiring API keys persist indefinitely if leaked.", "Assign bounded expiration and automated rotation.", "CWE-613", "high"))
        elif expires < ref_now:
            findings.append(Finding("APIKEY-EXPIRED-STILL-ACTIVE", f"API key '{kid}' is past expires_at but marked active", "high", "verified", kid, f"Key expired on {expires.date().isoformat()} yet remains active.", "Revoke or rotate immediately and enforce automated expiry.", "CWE-613", "high"))

        if created and (ref_now - created).days > max_age_days:
            age = (ref_now - created).days
            findings.append(Finding("APIKEY-UNROTATED", f"API key '{kid}' age ({age}d) exceeds rotation policy ({max_age_days}d)", "medium", "verified", kid, "Long-lived keys expand blast radius if compromised.", f"Rotate key and enforce <= {max_age_days}-day lifecycle.", "CWE-324", "high", evidence={"age_days": age}))

        if last_used and (ref_now - last_used).days > unused_days:
            idle = (ref_now - last_used).days
            findings.append(Finding("APIKEY-STALE-UNUSED", f"API key '{kid}' unused for {idle} days", "low", "verified", kid, "Stale active keys increase unnecessary attack surface.", "Verify owner and disable/revoke dormant keys.", "CWE-613", "high", evidence={"unused_days": idle}))

        if not scopes or any(s in {"*", "all", "admin:*", "*:*"} for s in scopes):
            findings.append(Finding("APIKEY-OVERBROAD-SCOPES", f"API key '{kid}' is unscoped or holds wildcard scope", "high", "verified", kid, "Keys without least-privilege scopes grant excessive API access.", "Assign minimal explicit per-resource scopes.", "CWE-250", "high", evidence={"scopes": scopes}))

        if not str(rec.get("owner") or "").strip():
            findings.append(Finding("APIKEY-MISSING-OWNER", f"API key '{kid}' has no documented owner", "low", "verified", kid, "Orphaned keys cannot be rotated or revoked cleanly during incidents.", "Assign a team/service owner in key metadata.", "CWE-1059", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"records_reviewed": len(records), "raw_secrets_redacted": True},
        limitations=["Relies on accuracy of exported timestamps and status fields."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit API key lifecycle metadata (CSV/JSON) offline.")
    parser.add_argument("--input", required=True, help="CSV or JSON API key inventory file.")
    parser.add_argument("--max-age-days", type=int, default=90)
    parser.add_argument("--unused-days", type=int, default=60)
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
        records, had_secret = _load_records(path)
        report = audit_keys(records, str(path), max_age_days=args.max_age_days, unused_days=args.unused_days, had_secret_col=had_secret)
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
