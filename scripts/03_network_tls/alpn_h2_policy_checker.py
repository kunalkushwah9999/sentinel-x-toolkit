#!/usr/bin/env python3
"""Review ALPN / HTTP/2 policy exports and proxy config settings offline.

Checks:
- Plaintext cleartext HTTP/2 (`h2c`) enabled in proxy/config exports (HTTP/2 smuggling / missing TLS risk)
- Deprecated `spdy`/`h2-14` protocols advertised in ALPN lists
- Missing `http/1.1` fallback note or overly high `http2_max_concurrent_streams` (> 256 Rapid Reset DoS hardening!)
- Missing `h2` ALPN on modern TLS endpoints

Usage example:
    python3 scripts/03_network_tls/alpn_h2_policy_checker.py --input alpn_config.json --format json

Limitations & false-positive notes:
- Offline review of config JSON or proxy snippets; confirm server patch levels for HTTP/2 CVEs
  (e.g., Rapid Reset CVE-2023-44487).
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

TOOL_NAME = "alpn_h2_policy_checker"
TOOL_VERSION = "0.1.0"


def audit_json(data: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    alpn = [str(x).lower() for x in (data.get("alpn_protocols") or data.get("alpn") or [])]
    if "h2c" in alpn or data.get("allow_h2c") is True:
        findings.append(Finding("ALPN-H2C-ENABLED", "Cleartext HTTP/2 (h2c) enabled", "medium", "verified", target, "Cleartext h2c exposes traffic if external-facing and increases request-smuggling risk behind misconfigured proxies.", "Use TLS-encrypted `h2` instead of `h2c`.", "CWE-319", "high"))
    for p in alpn:
        if p.startswith("spdy") or p in {"h2-14", "h2-15", "h2-16"}:
            findings.append(Finding("ALPN-DEPRECATED-PROTO", f"Deprecated ALPN protocol '{p}' advertised", "low", "verified", target, "SPDY and draft HTTP/2 tokens are obsolete.", "Remove legacy tokens and advertise `h2` and `http/1.1`.", "CWE-327", "high"))
    if alpn and "h2" not in alpn:
        findings.append(Finding("ALPN-NO-H2", "ALPN omits 'h2' (HTTP/2)", "info", "informational", target, "Endpoint advertises HTTP/1.1 only.", "Consider enabling `h2` with hardened stream limits.", "CWE-1059", "high"))
    streams = data.get("max_concurrent_streams")
    if isinstance(streams, int) and streams > 256:
        findings.append(Finding("H2-HIGH-CONCURRENT-STREAMS", f"HTTP/2 max_concurrent_streams ({streams}) exceeds 256", "medium", "verified", target, "Excessive concurrent stream caps amplify HTTP/2 Rapid Reset resource pressure.", "Lower `max_concurrent_streams` to <= 128–256.", "CWE-400", "high", evidence={"max_concurrent_streams": streams}))
    return findings


def audit_text(text: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        loc = f"{target}:{line_no}"
        if re.search(r"\bspdy\b", line, re.I):
            findings.append(Finding("ALPN-DEPRECATED-SPDY", "Deprecated SPDY directive detected", "low", "verified", loc, "Migrate from SPDY to HTTP/2 (`h2`).", "Replace `spdy` with `http2`.", "CWE-327", "high"))
        if re.search(r"\bh2c\b", line, re.I):
            findings.append(Finding("ALPN-H2C-REF", "Cleartext HTTP/2 (h2c) referenced in config", "medium", "potential", loc, "Confirm h2c is never exposed externally or bridged ambiguously from HTTP/1.1 proxies.", "Restrict to TLS `h2`.", "CWE-319", "medium"))
        m_st = re.search(r"http2_max_concurrent_streams\s+(\d+)", line, re.I)
        if m_st and int(m_st.group(1)) > 256:
            findings.append(Finding("H2-HIGH-CONCURRENT-STREAMS", f"Nginx http2_max_concurrent_streams ({m_st.group(1)}) > 256", "medium", "verified", loc, "High concurrent stream limits increase DoS pressure.", "Set `http2_max_concurrent_streams 128;`.", "CWE-400", "high"))
    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Review ALPN and HTTP/2 policy exports/configs offline.")
    parser.add_argument("--input", required=True, help="JSON policy export or Nginx/proxy config snippet.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    started = utc_now_iso()
    try:
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("JSON root must be an object.")
            findings = audit_json(data, str(path))
        else:
            findings = audit_text(raw, str(path))
        report = ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"input_type": path.suffix.lower().lstrip(".") or "text"}, limitations=["Offline policy review only; confirm runtime HTTP/2 CVE patches."])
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
