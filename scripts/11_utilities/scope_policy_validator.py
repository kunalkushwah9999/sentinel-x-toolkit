#!/usr/bin/env python3
"""Validate central SENTINEL-X scope policies and test candidate URLs/endpoints offline.

Usage example:
    python3 scripts/11_utilities/scope_policy_validator.py \
        --scope examples/scope.example.json \
        --check-url https://app.example.test/api/v1/health \
        --check-category http_headers --format json

Limitations & false-positive notes:
- Policy syntax validity does NOT establish legal or written authorization.
- Domain matching is lexical (no DNS resolution); verify CNAMEs manually.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_SCOPE_VIOLATION,
    add_common_args,
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "scope_policy_validator"
TOOL_VERSION = "0.1.0"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate scope.json policy files and check candidate targets.")
    parser.add_argument("--scope", required=True, help="Path to scope JSON policy file.")
    parser.add_argument("--check-url", action="append", default=[], help="Candidate URL to evaluate against policy.")
    parser.add_argument("--check-host", action="append", default=[], help="Candidate host or IP to evaluate.")
    parser.add_argument("--check-category", help="Optional testing category name to verify.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    started = utc_now_iso()

    try:
        scope = ScopeConfig.from_file(args.scope)
        warnings = scope.validate()
    except ScopeConfigError as exc:
        logger.error("Invalid scope policy: %s", exc)
        return EXIT_INPUT_ERROR

    checks: list[dict[str, Any]] = []
    any_denied = False

    for url in args.check_url:
        try:
            scope.check_url(url, category=args.check_category)
            checks.append({"kind": "url", "value": url, "allowed": True, "reason": "in_scope"})
        except ScopeViolation as exc:
            any_denied = True
            checks.append({"kind": "url", "value": url, "allowed": False, "reason": str(exc)})

    for host in args.check_host:
        try:
            scope.check_host(host)
            if args.check_category:
                scope.check_category(args.check_category)
            checks.append({"kind": "host", "value": host, "allowed": True, "reason": "in_scope"})
        except ScopeViolation as exc:
            any_denied = True
            checks.append({"kind": "host", "value": host, "allowed": False, "reason": str(exc)})

    if args.check_category and not args.check_url and not args.check_host:
        try:
            scope.check_category(args.check_category)
            checks.append({"kind": "category", "value": args.check_category, "allowed": True, "reason": "permitted"})
        except ScopeViolation as exc:
            any_denied = True
            checks.append({"kind": "category", "value": args.check_category, "allowed": False, "reason": str(exc)})

    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mode": "passive-offline",
        "scope_file": args.scope,
        "valid": True,
        "warnings": warnings,
        "checks": checks,
        "started_at": started,
        "finished_at": utc_now_iso(),
        "limitations": [
            "Valid syntax does not establish written authorization.",
            "Does not perform DNS lookups.",
        ],
    }

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Scope valid: True ({args.scope})",
        ]
        for w in warnings:
            lines.append(f"  WARN: {w}")
        for c in checks:
            verdict = "ALLOW" if c["allowed"] else "DENY"
            lines.append(f"  [{verdict}] {c['kind']}: {c['value']} ({c['reason']})")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)

    return EXIT_SCOPE_VIOLATION if any_denied else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
