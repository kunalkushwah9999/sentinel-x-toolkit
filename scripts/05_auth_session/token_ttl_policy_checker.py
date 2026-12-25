#!/usr/bin/env python3
"""Audit access/refresh/ID token, session, reset, and OTP TTL policies against safe lifetimes.

Parses JSON, YAML, `.env`, INI/properties, and Python/JS config files, normalizing durations
like `3600`, `"15m"`, `"7d"`, `"24h"`, `timedelta(days=30)`, and millisecond keys (`*_ms`).

Default baseline thresholds (overrideable via policy assumptions in docs):
- Access token: <= 3600s (1 hour; <= 900s recommended)
- ID token: <= 3600s (1 hour)
- Refresh token: <= 30 days (flag > 30 days; critical/high if never expiring / 0 / None)
- Password reset token: <= 3600s (1 hour)
- OTP / verification code: <= 600s (10 minutes)
- Session idle timeout: <= 86400s (24 hours; note lower for high-risk apps)

Usage example:
    python3 scripts/05_auth_session/token_ttl_policy_checker.py --input ./config --format json

Limitations & false-positive notes:
- Keys without explicit units are assumed seconds unless suffixed `_ms`, `_min`, `_minutes`,
  `_hr`, `_hours`, or `_days`.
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

TOOL_NAME = "token_ttl_policy_checker"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".json", ".yaml", ".yml", ".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".py", ".js", ".ts"}
MAX_FILE_BYTES = 1_000_000

UNIT_MULT = {
    "ms": 0.001,
    "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
    "y": 31536000, "yr": 31536000, "year": 31536000, "years": 31536000,
}

# (category, key regex, max_seconds, severity_if_exceeded, label)
POLICIES: list[tuple[str, re.Pattern[str], int, str, str]] = [
    ("access_token", re.compile(r"(?:access_?token|jwt|auth_?token|bearer).{0,20}(?:ttl|expir|lifetime|max_?age)", re.I), 3600, "high", "Access/JWT token"),
    ("id_token", re.compile(r"id_?token.{0,20}(?:ttl|expir|lifetime|max_?age)", re.I), 3600, "medium", "ID token"),
    ("refresh_token", re.compile(r"refresh_?token.{0,20}(?:ttl|expir|lifetime|max_?age)", re.I), 30 * 86400, "medium", "Refresh token"),
    ("password_reset", re.compile(r"(?:reset|recovery).{0,20}(?:token|link)?.{0,15}(?:ttl|expir|lifetime|max_?age)", re.I), 3600, "high", "Password reset token"),
    ("otp_code", re.compile(r"(?:otp|totp|mfa_?code|verify_?code|verification_?code).{0,20}(?:ttl|expir|lifetime)", re.I), 600, "medium", "OTP/verification code"),
    ("session", re.compile(r"(?:session|cookie).{0,20}(?:ttl|expir|lifetime|max_?age|cookie_?age)", re.I), 86400, "medium", "Session"),
]

KV_LINE_RE = re.compile(r"""^\s*['"]?([A-Za-z_][A-Za-z0-9_.-]*)['"]?\s*[:=]\s*['"]?([^'"#\n,]+?)['"]?\s*,?\s*$""")
DUR_STR_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]+)?\s*$")
TIMEDELTA_RE = re.compile(r"timedelta\s*\(\s*(days|hours|minutes|seconds|weeks)\s*=\s*(\d+(?:\.\d+)?)", re.I)


def _to_seconds(key: str, raw_val: Any) -> tuple[float | None, bool]:
    """Return (seconds, never_expires)."""
    if raw_val is None:
        return None, True
    if isinstance(raw_val, bool):
        return None, False
    if isinstance(raw_val, (int, float)):
        val = float(raw_val)
    else:
        s = str(raw_val).strip()
        if s.lower() in {"none", "null", "never", "infinite", "infinity", "0", "-1"}:
            return None, True
        td = TIMEDELTA_RE.search(s)
        if td:
            return float(td.group(2)) * UNIT_MULT[td.group(1).lower()], False
        m = DUR_STR_RE.match(s)
        if not m:
            return None, False
        val = float(m.group(1))
        if m.group(2):
            unit = m.group(2).lower()
            if unit not in UNIT_MULT:
                return None, False
            return val * UNIT_MULT[unit], (val <= 0)

    if val <= 0:
        return None, True
    kl = key.lower()
    if kl.endswith(("_ms", "millis", "milliseconds")) or kl.endswith("ms"):
        return val * 0.001, False
    if kl.endswith(("_min", "_mins", "_minutes", "_minute")):
        return val * 60, False
    if kl.endswith(("_hr", "_hrs", "_hour", "_hours")):
        return val * 3600, False
    if kl.endswith(("_day", "_days")):
        return val * 86400, False
    return val, False


def _fmt_dur(secs: float) -> str:
    if secs >= 86400:
        return f"{secs / 86400:.1f}d"
    if secs >= 3600:
        return f"{secs / 3600:.1f}h"
    if secs >= 60:
        return f"{secs / 60:.1f}m"
    return f"{secs:.0f}s"


def _flatten_pairs(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                pairs.extend(_flatten_pairs(v, full))
            else:
                pairs.append((full, v))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            pairs.extend(_flatten_pairs(item, f"{prefix}[{idx}]"))
    return pairs


def _evaluate_pair(key: str, val: Any, loc: str) -> Finding | None:
    leaf = key.rsplit(".", 1)[-1]
    for cat, pat, max_s, sev, label in POLICIES:
        if not pat.search(leaf) and not pat.search(key):
            continue
        secs, never = _to_seconds(leaf, val)
        if never:
            return Finding(
                rule_id="TTL-NEVER-EXPIRES",
                title=f"{label} TTL '{key}' appears unbounded/non-expiring",
                severity="high",
                status="potential",
                target=loc,
                description=f"'{key}' is set to a non-expiring sentinel ({val!r}), enlarging the replay window of stolen credentials.",
                remediation=f"Enforce an explicit finite TTL <= {_fmt_dur(max_s)} for {label.lower()}s.",
                cwe="CWE-613",
                confidence="medium",
                evidence={"key": key, "category": cat, "max_seconds": max_s},
            )
        if secs is not None and secs > max_s:
            return Finding(
                rule_id=f"TTL-{cat.upper()}-TOO-LONG",
                title=f"{label} TTL '{key}' ({_fmt_dur(secs)}) exceeds baseline ({_fmt_dur(max_s)})",
                severity=sev,
                status="potential",
                target=loc,
                description=f"Configured lifetime {_fmt_dur(secs)} exceeds recommended maximum {_fmt_dur(max_s)} (CWE-613).",
                remediation=f"Shorten '{key}' to <= {_fmt_dur(max_s)}; pair short access tokens with rotating refresh tokens.",
                cwe="CWE-613",
                confidence="high",
                evidence={"key": key, "category": cat, "seconds": round(secs, 2), "max_seconds": max_s},
                false_positive_notes="Verify whether unit suffix matches parser expectations (e.g., seconds vs milliseconds).",
            )
        break
    return None


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        item for item in sorted(path.rglob("*"))
        if not any(part in SKIP_DIRS for part in item.parts)
        and item.is_file() and (item.suffix.lower() in SCAN_EXTS or item.name.startswith(".env"))
    ]


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    checked = 0

    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            suffix = fpath.suffix.lower()
            if suffix == ".json":
                data = json.loads(text)
                for k, v in _flatten_pairs(data):
                    checked += 1
                    f = _evaluate_pair(k, v, f"{rel}:{k}")
                    if f:
                        findings.append(f)
            elif suffix in {".yaml", ".yml"}:
                import yaml

                data = yaml.safe_load(text)
                for k, v in _flatten_pairs(data):
                    checked += 1
                    f = _evaluate_pair(k, v, f"{rel}:{k}")
                    if f:
                        findings.append(f)
            else:
                for line_no, line in enumerate(text.splitlines(), 1):
                    if line.lstrip().startswith(("#", "//")):
                        continue
                    m = KV_LINE_RE.match(line)
                    if not m:
                        continue
                    checked += 1
                    f = _evaluate_pair(m.group(1), m.group(2), f"{rel}:{line_no}")
                    if f:
                        findings.append(f)
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "keys_evaluated": checked},
        limitations=["Assumes bare integer TTLs are seconds unless key ends with _ms/_min/_hours/_days."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit token/session/reset/OTP TTL settings offline.")
    parser.add_argument("--input", required=True, help="Config file or directory to inspect.")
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
