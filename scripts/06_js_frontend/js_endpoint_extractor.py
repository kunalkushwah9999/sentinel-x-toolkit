#!/usr/bin/env python3
"""Statically extract and classify endpoints, URLs, and GraphQL paths from JS/HTML files.

Usage example:
    python3 scripts/06_js_frontend/js_endpoint_extractor.py --input ./frontend_dist --format json

Limitations & false-positive notes:
- Regex extraction on bundled/minified JavaScript cannot resolve dynamically
  concatenated URLs, encrypted configs, or runtime template expressions.
- XML namespaces, license URLs, and static schema references are filtered where
  recognized, though some non-endpoint strings may still appear.
- Extracted third-party domains are classified as external and never probed.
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

TOOL_NAME = "js_endpoint_extractor"
TOOL_VERSION = "0.1.0"

SUPPORTED_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm"}
ABS_URL_RE = re.compile(r"""(?P<url>(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)""")
REL_PATH_RE = re.compile(
    r"""["'`](?P<path>/(?:api|v\d+|graphql|auth|oauth|admin|internal|webhooks?|ws|socket\.io|rest)(?:/[A-Za-z0-9._:${}-]*)*)["'`]"""
)
FETCH_CALL_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|\.open\s*\(\s*["'][A-Z]+["']\s*,)\s*\(?\s*["'`](?P<path>/[A-Za-z0-9._:${}?&=-]+)["'`]"""
)
IGNORED_HOSTS = {"www.w3.org", "schemas.xmlsoap.org", "json-schema.org", "example.com"}
STATIC_EXT_RE = re.compile(r"\.(?:png|jpg|jpeg|gif|svg|webp|woff2?|ttf|css|ico|map)(?:\?|$)", re.IGNORECASE)


def _classify_endpoint(value: str, source_file: str, scope: ScopeConfig | None) -> dict[str, Any] | None:
    cleaned = value.rstrip("',;)\"]}`>")
    if not cleaned or STATIC_EXT_RE.search(cleaned):
        return None
    if cleaned.startswith(("http://", "https://", "ws://", "wss://")):
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if not host or host in IGNORED_HOSTS:
            return None
        category = "websocket" if parsed.scheme.lower() in {"ws", "wss"} else "absolute_url"
        if "graphql" in parsed.path.lower():
            category = "graphql"
        elif "/api/" in parsed.path.lower() or re.search(r"/v\d+/", parsed.path.lower()):
            category = "api_url"
        in_scope: bool | None = None
        if scope is not None:
            in_scope, _ = scope.is_host_in_scope(host)
        return {
            "endpoint": cleaned,
            "kind": category,
            "host": host,
            "scheme": parsed.scheme.lower(),
            "in_scope": in_scope,
            "source_file": source_file,
        }

    category = "relative_route"
    low = cleaned.lower()
    if "graphql" in low:
        category = "graphql"
    elif low.startswith(("/admin", "/internal")):
        category = "privileged_route_hint"
    elif low.startswith(("/auth", "/oauth")):
        category = "auth_route"
    elif low.startswith(("/api", "/v1", "/v2", "/v3", "/rest")):
        category = "api_route"
    elif low.startswith(("/ws", "/socket.io")):
        category = "websocket"
    return {
        "endpoint": cleaned,
        "kind": category,
        "host": None,
        "scheme": None,
        "in_scope": None,
        "source_file": source_file,
    }


def extract_from_text(text: str, source_file: str, scope: ScopeConfig | None = None) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for regex, group in ((ABS_URL_RE, "url"), (REL_PATH_RE, "path"), (FETCH_CALL_RE, "path")):
        for match in regex.finditer(text):
            item = _classify_endpoint(match.group(group), source_file, scope)
            if item is not None:
                results.append(item)
    return results


def iter_target_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    files: list[Path] = []
    for candidate in sorted(path.rglob("*")):
        if candidate.is_file() and candidate.suffix.lower() in SUPPORTED_SUFFIXES:
            files.append(candidate)
    return files


def scan_path(target_path: Path, scope: ScopeConfig | None = None, max_bytes: int = 5_000_000) -> ToolReport:
    started = utc_now_iso()
    dedup: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    files = iter_target_files(target_path)
    skipped_large = 0

    for fp in files:
        if fp.stat().st_size > max_bytes:
            skipped_large += 1
            continue
        content = fp.read_text(encoding="utf-8", errors="ignore")
        for item in extract_from_text(content, str(fp), scope):
            key = item["endpoint"]
            if key not in dedup:
                dedup[key] = item

    endpoints = sorted(dedup.values(), key=lambda x: (x["kind"], x["endpoint"]))
    for ep in endpoints:
        if ep["scheme"] in {"http", "ws"} and ep["host"] not in {None, "localhost", "127.0.0.1"}:
            findings.append(
                Finding(
                    rule_id="JS-INSECURE-ENDPOINT-SCHEME",
                    title=f"Unencrypted {ep['scheme']}:// endpoint reference in frontend code",
                    severity="low",
                    status="potential",
                    target=ep["endpoint"],
                    description=f"Found in {ep['source_file']}; plaintext transport risks interception if used at runtime.",
                    remediation="Use `https://` or `wss://` for non-local endpoints.",
                    cwe="CWE-319",
                    confidence="medium",
                    false_positive_notes="May reside in dead code, comments, or test fixtures.",
                )
            )
        elif ep["kind"] == "privileged_route_hint":
            findings.append(
                Finding(
                    rule_id="JS-PRIVILEGED-ROUTE-REF",
                    title="Frontend references admin/internal route path",
                    severity="info",
                    status="potential",
                    target=ep["endpoint"],
                    description=f"Route referenced in {ep['source_file']}; verify server-side authorization enforces role checks.",
                    remediation="Confirm privileged APIs enforce RBAC server-side regardless of frontend visibility.",
                    cwe="CWE-862",
                    confidence="low",
                    false_positive_notes="Visibility of a route string in client JS is not itself a vulnerability.",
                )
            )
        elif ep["kind"] == "graphql":
            findings.append(
                Finding(
                    rule_id="JS-GRAPHQL-ENDPOINT-DISCOVERED",
                    title="GraphQL endpoint reference discovered in frontend asset",
                    severity="info",
                    status="verified",
                    target=ep["endpoint"],
                    description=f"Referenced in {ep['source_file']}; review introspection/depth/auth controls.",
                    remediation="Disable introspection in production if unneeded and enforce query cost/depth limits.",
                    confidence="high",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files) - skipped_large,
            "files_skipped_size": skipped_large,
            "endpoint_count": len(endpoints),
            "endpoints": endpoints,
        },
        limitations=[
            "Static regex analysis only; dynamically constructed paths may be missed.",
            "External third-party URLs are never contacted or added to scope.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract and classify endpoints from local JS/HTML files.")
    parser.add_argument("--input", required=True, help="JS/HTML file or directory to scan.")
    parser.add_argument("--scope", help="Optional scope JSON to label absolute URLs as in/out of scope.")
    parser.add_argument("--max-bytes", type=int, default=5_000_000, help="Skip files larger than this size.")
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
        report = scan_path(target, scope=scope, max_bytes=args.max_bytes)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
