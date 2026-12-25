#!/usr/bin/env python3
"""Safely parse XML sitemaps and sitemap indexes offline (or via scoped GET) using `defusedxml`.

Checks:
- Parses `<urlset>` and `<sitemapindex>` safely (XXE/DTD/billion-laughs blocked).
- Deduplicates URLs, flags plaintext `http://` URLs, flags cross-origin hosts
  without contacting them, and flags malformed `<loc>` entries.

Usage example:
    python3 scripts/01_passive_recon/sitemap_xml_inventory.py --input sitemap.xml --own-host app.example.test --format json

Limitations & false-positive notes:
- Strictly requires `defusedxml`.
- Nested `<sitemap>` URLs inside a `<sitemapindex>` are inventoried only and never auto-fetched.
"""

from __future__ import annotations

import argparse
import sys
import urllib.error
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_VIOLATION,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.http_safe import safe_fetch
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "sitemap_xml_inventory"
TOOL_VERSION = "0.1.0"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def audit_sitemap(xml_text: str, target: str, *, own_host: str | None = None, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    try:
        from defusedxml import ElementTree as DefusedET
    except ImportError as exc:
        raise ValueError("Package 'defusedxml' is required for safe sitemap XML parsing.") from exc

    root = DefusedET.fromstring(xml_text)
    root_tag = _local(root.tag)
    if root_tag not in {"urlset", "sitemapindex"}:
        raise ValueError(f"Expected <urlset> or <sitemapindex> root tag, got <{root_tag}>.")

    findings: list[Finding] = []
    seen: set[str] = set()
    urls: list[str] = []
    nested_sitemaps: list[str] = []
    dup_count = 0
    external_hosts: set[str] = set()

    for elem in root.iter():
        tag = _local(elem.tag)
        if tag != "loc" or not elem.text:
            continue
        loc = elem.text.strip()
        if not loc:
            continue
        if loc in seen:
            dup_count += 1
            continue
        seen.add(loc)

        parsed = urlparse(loc)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            findings.append(
                Finding(
                    rule_id="SITEMAP-INVALID-LOC",
                    title="Malformed URL inside sitemap <loc>",
                    severity="low",
                    status="verified",
                    target=target,
                    description=f"Invalid `<loc>` entry: {loc[:120]!r}.",
                    remediation="Ensure all sitemap `<loc>` entries are valid absolute HTTPS URLs.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )
            continue

        if root_tag == "sitemapindex":
            nested_sitemaps.append(loc)
        else:
            urls.append(loc)

        if parsed.scheme.lower() == "http":
            findings.append(
                Finding(
                    rule_id="SITEMAP-HTTP-URL",
                    title="Sitemap lists plaintext HTTP URL",
                    severity="low",
                    status="verified",
                    target=loc,
                    description="Sitemap advertises an unencrypted `http://` URL.",
                    remediation="Canonicalize sitemap links to `https://`.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        if own_host and parsed.hostname.lower() != own_host.lower():
            external_hosts.add(parsed.hostname.lower())

    for ext_host in sorted(external_hosts):
        findings.append(
            Finding(
                rule_id="SITEMAP-EXTERNAL-HOST",
                title=f"Sitemap references external hostname '{ext_host}'",
                severity="info",
                status="verified",
                target=target,
                description="External host recorded passively only (never auto-probed or added to scope).",
                remediation="Verify external references are intentional.",
                confidence="high",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "root_type": root_tag,
            "unique_urls": len(urls),
            "nested_sitemaps": len(nested_sitemaps),
            "duplicates_removed": dup_count,
            "external_hosts": sorted(external_hosts),
            "urls": urls,
            "sitemap_locs": nested_sitemaps,
            "xxe_safe_parser": "defusedxml",
        },
        limitations=[
            "Nested sitemaps are listed only and never automatically fetched.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely parse XML sitemaps offline or via scoped GET.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Local sitemap.xml file.")
    group.add_argument("--url", help="Authorized in-scope sitemap URL.")
    parser.add_argument("--own-host", help="Primary hostname for external-host flagging.")
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Sitemap file not found: %s", path)
                return EXIT_INPUT_ERROR
            report = audit_sitemap(path.read_text(encoding="utf-8"), str(path), own_host=args.own_host)
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(
                args.url,
                scope=scope,
                category="passive",
                authorized=args.confirm_authorized,
                method="GET",
                timeout=args.timeout,
            )
            own = args.own_host or urlparse(resp.url).hostname
            report = audit_sitemap(resp.body.decode("utf-8", errors="replace"), resp.url, own_host=own, mode="active-scoped")
            report.metadata["http_status"] = resp.status
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except Exception as exc:
        if type(exc).__name__ in {"ParseError", "DefusedXmlException", "EntitiesForbidden", "DTDForbidden", "ExternalReferenceForbidden", "ValueError", "ScopeConfigError"}:
            logger.error("Invalid/unsafe sitemap input: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, (OSError, urllib.error.URLError)):
            logger.error("Runtime error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
