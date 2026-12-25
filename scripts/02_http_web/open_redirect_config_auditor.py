#!/usr/bin/env python3
"""Audit redirect allowlist configs and regex patterns for open-redirect pitfalls.

Accepts JSON (`{"allowed_hosts": [...], "allowed_patterns": [...]}`) or TXT lines.
Flags:
- Unanchored host/URL regexes (`^https://example.com` matching `https://example.com.evil.test`!).
- Unescaped dots in regexes (`example.com` matching `exampleXcom`).
- Wildcard `*` entries or broad leading-dot suffixes.
- Plaintext `http://` allowlist entries.
- Userinfo `@` or double-slash `//` ambiguity.

Usage example:
    python3 scripts/02_http_web/open_redirect_config_auditor.py --input allowlist.json --format json

Limitations & false-positive notes:
- Static policy review only; does not send probes to live redirect endpoints.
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

TOOL_NAME = "open_redirect_config_auditor"
TOOL_VERSION = "0.1.0"


def audit_allowlist(hosts: list[str], patterns: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for h in hosts:
        item = h.strip()
        if not item:
            continue
        if item == "*" or item.startswith("*.") or item.startswith("."):
            findings.append(Finding("OPENREDIR-WILDCARD-HOST", f"Overly broad redirect host allowlist entry '{item}'", "medium", "verified", item, "Wildcards or leading dots allow arbitrary subdomains (including potentially abandoned/user-hosted ones).", "Allowlist exact hostnames explicitly.", "CWE-601", "high"))
        if item.lower().startswith("http://"):
            findings.append(Finding("OPENREDIR-HTTP-ENTRY", f"Plaintext HTTP entry in redirect allowlist: '{item}'", "medium", "verified", item, "Permits redirect downgrades to unencrypted HTTP.", "Use `https://` entries only.", "CWE-319", "high"))
        if "@" in item:
            findings.append(Finding("OPENREDIR-USERINFO-ENTRY", f"Userinfo '@' found in allowlist entry '{item}'", "high", "verified", item, "Userinfo causes host-confusion between parsers.", "Strip userinfo and validate parsed `hostname` exactly.", "CWE-601", "high"))
        if item.startswith("https://") and item.count("/") == 2:
            findings.append(Finding("OPENREDIR-PREFIX-ORIGIN-NOTE", f"Origin entry '{item}' lacks trailing '/' (verify exact-host parser, not startswith)", "info", "potential", item, "If checked via `url.startswith(...)`, `https://app.test` matches `https://app.test.evil.example`.", "Parse with a URL library and compare `scheme`, `hostname`, and `port` strictly.", "CWE-601", "medium"))

    for pat in patterns:
        p = pat.strip()
        if not p:
            continue
        try:
            re.compile(p)
        except re.error as exc:
            findings.append(Finding("OPENREDIR-INVALID-REGEX", f"Invalid redirect regex '{p}': {exc}", "low", "verified", target, "Malformed regex fails validation.", "Fix regex syntax.", "CWE-20", "high"))
            continue
        if not p.startswith("^"):
            findings.append(Finding("OPENREDIR-UNANCHORED-START", f"Redirect regex lacks start anchor '^': '{p}'", "high", "verified", p, "Unanchored regex matches arbitrary URLs containing the trusted domain anywhere (e.g., in query strings).", "Anchor both ends (`^https://exact\\.example\\.com(?:/.*)?$`).", "CWE-601", "high"))
        if not p.endswith("$") and "/$" not in p and not p.endswith("(?:/.*)?"):
            findings.append(Finding("OPENREDIR-UNANCHORED-END", f"Redirect regex lacks end anchor '$': '{p}'", "high", "verified", p, "Missing `$` allows suffix bypasses like `trusted.com.evil.example`.", "Add `$` anchor after exact host/path match.", "CWE-601", "high"))
        if re.search(r"[a-zA-Z0-9]\.[a-zA-Z]{2,}", p) and r"\." not in p:
            findings.append(Finding("OPENREDIR-UNESCAPED-DOT", f"Redirect regex contains unescaped dot in domain: '{p}'", "medium", "verified", p, "Unescaped `.` matches any single character (e.g., `exampleXcom`).", "Escape literal dots as `\\.`.", "CWE-601", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"hosts_checked": len(hosts), "patterns_checked": len(patterns)}, limitations=["Static allowlist review only; confirm runtime parser normalization matches allowlist semantics."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit redirect allowlist hosts and regexes offline.")
    parser.add_argument("--input", required=True, help="JSON config or TXT list of allowed redirect entries.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("JSON root must be an object.")
            hosts = [str(x) for x in data.get("allowed_hosts") or []]
            patterns = [str(x) for x in data.get("allowed_patterns") or []]
        else:
            hosts = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            patterns = []
        report = audit_allowlist(hosts, patterns, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
