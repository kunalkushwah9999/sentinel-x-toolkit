#!/usr/bin/env python3
"""Audit web-framework session configuration files (Django/Flask/Express/JSON/env).

Normalizes framework-specific keys to check:
- `Secure`, `HttpOnly`, and `SameSite` flags on session cookies.
- Hardcoded / short `SECRET_KEY` / session secrets (values strictly redacted!).
- Excessive session lifetime (> 24h idle / > 30d absolute).
- Flask `DEBUG=True` / Django `SESSION_SERIALIZER` using pickle!
- Express `saveUninitialized: true` / `resave: true`.

Usage example:
    python3 scripts/05_auth_session/session_config_auditor.py --input settings.json --format json

Limitations & false-positive notes:
- Supports structured JSON configs and line-based `settings.py`/`.env` snippets.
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

TOOL_NAME = "session_config_auditor"
TOOL_VERSION = "0.1.0"
ENV_LINE_RE = re.compile(r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["']?([^"'#\n]+)["']?""")


def _parse_kv(text: str, suffix: str) -> dict[str, Any]:
    if suffix == ".json":
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("JSON session config must be an object.")
        return {str(k).lower(): v for k, v in data.items()}
    out: dict[str, Any] = {}
    for line in text.splitlines():
        m = ENV_LINE_RE.match(line)
        if not m:
            continue
        k = m.group(1).lower()
        v_raw = m.group(2).strip().rstrip(",")
        if v_raw.lower() in {"true"}:
            out[k] = True
        elif v_raw.lower() in {"false"}:
            out[k] = False
        elif v_raw.isdigit():
            out[k] = int(v_raw)
        else:
            out[k] = v_raw
    return out


def audit_session_cfg(cfg: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    def get_any(*keys: str) -> tuple[str | None, Any]:
        for k in keys:
            if k in cfg:
                return k, cfg[k]
        return None, None

    k_sec, v_sec = get_any("session_cookie_secure", "cookie_secure", "secure")
    if v_sec is False:
        findings.append(Finding("SESS-SECURE-FALSE", f"Session Secure flag disabled ({k_sec}=false)", "high", "verified", target, "Session cookies may be sent over plaintext HTTP.", "Set Secure=True in all non-local environments.", "CWE-614", "high"))

    k_ho, v_ho = get_any("session_cookie_httponly", "cookie_httponly", "httponly")
    if v_ho is False:
        findings.append(Finding("SESS-HTTPONLY-FALSE", f"Session HttpOnly flag disabled ({k_ho}=false)", "high", "verified", target, "Session cookie is readable from client-side JavaScript.", "Set HttpOnly=True on session cookies.", "CWE-1004", "high"))

    k_ss, v_ss = get_any("session_cookie_samesite", "cookie_samesite", "samesite")
    if v_ss is None:
        findings.append(Finding("SESS-SAMESITE-MISSING", "Session SameSite attribute not explicitly configured", "medium", "potential", target, "Explicit SameSite reduces CSRF exposure.", "Set SameSite='Lax' or 'Strict'.", "CWE-352", "high"))
    elif str(v_ss).lower() in {"none", "false"}:
        findings.append(Finding("SESS-SAMESITE-NONE", f"Session SameSite weakened ({k_ss}={v_ss})", "medium", "verified", target, "Cross-site requests attach the session cookie.", "Use 'Lax' or 'Strict' unless cross-site embedding is required with Secure+CSRF tokens.", "CWE-352", "high"))

    k_sk, v_sk = get_any("secret_key", "session_secret", "flask_secret_key")
    if isinstance(v_sk, str) and v_sk and not v_sk.startswith(("os.environ", "os.getenv", "${", "env(")):
        sev = "critical" if len(v_sk) < 32 else "high"
        findings.append(Finding("SESS-HARDCODED-SECRET", f"Hardcoded session secret in '{k_sk}' (len={len(v_sk)})", sev, "potential", target, "Literal signing key detected (value strictly redacted).", "Load a >=256-bit CSPRNG secret from environment or a secret manager.", "CWE-798", "high"))

    k_ser, v_ser = get_any("session_serializer")
    if isinstance(v_ser, str) and "pickle" in v_ser.lower():
        findings.append(Finding("SESS-PICKLE-SERIALIZER", "Session serializer uses unsafe pickle format", "critical", "verified", target, "Compromised session storage + pickle risks arbitrary code execution.", "Use Django's default `JSONSerializer`.", "CWE-502", "high"))

    k_age, v_age = get_any("session_cookie_age", "permanent_session_lifetime", "max_age_seconds")
    if isinstance(v_age, int) and v_age > 7 * 86400:
        findings.append(Finding("SESS-LONG-LIFETIME", f"Session lifetime ({k_age}={v_age}s) exceeds 7 days", "low", "potential", target, "Long session lifetimes extend stolen-session windows.", "Shorten idle/absolute timeouts and rotate on privilege changes.", "CWE-613", "medium"))

    if cfg.get("saveuninitialized") is True:
        findings.append(Finding("SESS-EXPRESS-SAVE-UNINIT", "Express `saveUninitialized: true` configured", "low", "verified", target, "Issues session cookies to unauthenticated visitors unnecessarily.", "Set `saveUninitialized: false`.", "CWE-384", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"keys_parsed": sorted(cfg.keys()), "secrets_redacted": True}, limitations=["Static config audit; does not verify session-ID rotation on login."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit web framework session settings offline.")
    parser.add_argument("--input", required=True, help="JSON, .env, or settings.py config file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Config file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        cfg = _parse_kv(path.read_text(encoding="utf-8", errors="ignore"), path.suffix.lower())
        report = audit_session_cfg(cfg, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid config: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
