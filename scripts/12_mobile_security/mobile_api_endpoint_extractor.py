#!/usr/bin/env python3
"""Extract API endpoints and Retrofit/OkHttp/URLSession routes from mobile source code.

Supports Kotlin/Java (`.kt`, `.java`), Swift/Obj-C (`.swift`, `.m`, `.mm`), and Dart
(`.dart`). Flags plaintext `http://` endpoints, labels absolute URLs as in/out of
scope against optional `--scope`, and never probes extracted hosts!

Usage example:
    python3 scripts/12_mobile_security/mobile_api_endpoint_extractor.py \
        --input ./mobile_src --scope examples/scope.example.json --format json

Limitations & false-positive notes:
- Static regex extraction cannot resolve concatenated/obfuscated runtime base URLs.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
from sentinelx_core.scope import ScopeConfig, ScopeConfigError

TOOL_NAME = "mobile_api_endpoint_extractor"
TOOL_VERSION = "0.1.0"
EXTS = {".kt", ".kts", ".java", ".swift", ".m", ".mm", ".dart"}
SKIP_DIRS = {".git", "build", "DerivedData", "Pods"}
ABS_URL_RE = re.compile(r"""["']((?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)["']""")
RETROFIT_RE = re.compile(r"""@(GET|POST|PUT|PATCH|DELETE|HEAD)\s*\(\s*["']([^"']+)["']""")
IGNORED_HOSTS = {"schemas.android.com", "www.w3.org", "www.apple.com", "example.com"}


def scan_mobile_apis(target: Path, scope: ScopeConfig | None = None) -> ToolReport:
    started = utc_now_iso()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if p.is_file() and p.suffix.lower() in EXTS and not (SKIP_DIRS & set(p.parts))
    ]
    endpoints: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []

    for fp in files:
        text = fp.read_text(encoding="utf-8", errors="ignore")
        for m in ABS_URL_RE.finditer(text):
            url = m.group(1)
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if not host or host in IGNORED_HOSTS:
                continue
            in_scope: bool | None = None
            if scope is not None:
                in_scope, _ = scope.is_host_in_scope(host)
            endpoints.setdefault(url, {"kind": "absolute_url", "endpoint": url, "scheme": parsed.scheme.lower(), "host": host, "in_scope": in_scope, "source": str(fp)})
            if parsed.scheme.lower() in {"http", "ws"} and host not in {"localhost", "127.0.0.1", "10.0.2.2"}:
                findings.append(Finding("MOB-API-CLEARTEXT-URL", f"Plaintext {parsed.scheme}:// endpoint in mobile source", "high", "potential", url, f"Found in `{fp}`. Verify whether used in production API calls.", "Use `https://` / `wss://` exclusively.", "CWE-319", "medium"))

        for m in RETROFIT_RE.finditer(text):
            verb, route = m.group(1).upper(), m.group(2)
            key = f"{verb} {route}"
            endpoints.setdefault(key, {"kind": "retrofit_route", "method": verb, "endpoint": route, "scheme": None, "host": None, "in_scope": None, "source": str(fp)})
            if "graphql" in route.lower():
                findings.append(Finding("MOB-API-GRAPHQL-ROUTE", f"GraphQL route referenced in mobile source: {key}", "info", "verified", key, f"Referenced in `{fp}`; review introspection/depth/auth rules.", "Ensure server disables introspection if unneeded and enforces cost limits.", confidence="high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "endpoint_count": len(endpoints), "endpoints": [endpoints[k] for k in sorted(endpoints)]},
        limitations=["Does not probe discovered URLs; Android emulator `10.0.2.2` is treated as local dev."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract API endpoints from Android/iOS/Flutter source code offline.")
    parser.add_argument("--input", required=True, help="Mobile source file or directory.")
    parser.add_argument("--scope", help="Optional scope JSON to label absolute hosts.")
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
    scope: ScopeConfig | None = None
    if args.scope:
        try:
            scope = ScopeConfig.from_file(args.scope)
        except ScopeConfigError as exc:
            logger.error("Invalid scope config: %s", exc)
            return EXIT_INPUT_ERROR
    try:
        report = scan_mobile_apis(target, scope=scope)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
