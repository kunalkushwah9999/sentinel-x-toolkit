#!/usr/bin/env python3
"""Parse and audit `robots.txt` files offline (or via authorized scoped GET).

RFC 9309-aware parser tracking user-agent groups, `Allow`/`Disallow`, `Sitemap`,
and `Crawl-delay`. Highlights sensitive path disclosures (remembering that
`robots.txt` is public, NOT an access control!) and insecure/cross-origin sitemaps.

Usage example:
    python3 scripts/01_passive_recon/robots_txt_auditor.py --input robots.txt --format json

Limitations & false-positive notes:
- Listing a path in `Disallow` does not prove it is accessible without auth;
  it is a public information-disclosure / hardening hygiene signal only.
- Sitemap URLs on external hosts are classified only and never contacted.
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.error
from pathlib import Path
from typing import Any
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

TOOL_NAME = "robots_txt_auditor"
TOOL_VERSION = "0.1.0"

SENSITIVE_PATH_RE = re.compile(
    r"(?:/|^)(?:admin|wp-admin|internal|private|secret|backup|backups|dump|db|database|\.git|\.env|\.svn|debug|staging|phpinfo|actuator|swagger|graphql|console|server-status|config|credentials)(?:/|$|\.)",
    re.IGNORECASE,
)


def parse_robots(text: str) -> tuple[list[dict[str, Any]], list[str], list[tuple[int, str]]]:
    groups: list[dict[str, Any]] = []
    current_group: dict[str, Any] | None = None
    saw_rule = False
    sitemaps: list[str] = []
    malformed: list[tuple[int, str]] = []

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            malformed.append((line_no, line))
            continue
        key_raw, val_raw = line.split(":", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip()

        if key == "user-agent":
            if current_group is None or saw_rule:
                current_group = {"agents": [val], "disallow": [], "allow": [], "crawl_delay": None}
                groups.append(current_group)
                saw_rule = False
            else:
                current_group["agents"].append(val)
        elif key == "sitemap":
            sitemaps.append(val)
        elif key == "disallow":
            if current_group is None:
                malformed.append((line_no, f"Disallow before User-agent: {line}"))
                continue
            saw_rule = True
            if val:
                current_group["disallow"].append((line_no, val))
        elif key == "allow":
            if current_group is None:
                malformed.append((line_no, f"Allow before User-agent: {line}"))
                continue
            saw_rule = True
            if val:
                current_group["allow"].append((line_no, val))
        elif key == "crawl-delay":
            if current_group is not None:
                current_group["crawl_delay"] = val
                saw_rule = True
        else:
            malformed.append((line_no, line))

    return groups, sitemaps, malformed


def audit_robots(text: str, target: str, *, own_host: str | None = None, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    groups, sitemaps, malformed = parse_robots(text)
    findings: list[Finding] = []
    disallowed_seen: set[str] = set()
    sensitive_paths: list[str] = []

    for grp in groups:
        agents = ", ".join(grp["agents"])
        for line_no, rule_path in grp["disallow"]:
            if rule_path in disallowed_seen:
                continue
            disallowed_seen.add(rule_path)
            if rule_path == "/" and "*" in grp["agents"]:
                findings.append(
                    Finding(
                        rule_id="ROBOTS-DISALLOW-ALL",
                        title="robots.txt disallows entire site for all crawlers",
                        severity="info",
                        status="verified",
                        target=f"{target}:{line_no}",
                        description=f"Rule `Disallow: /` applies to User-agent `{agents}` (non-security control).",
                        remediation="Confirm this is intentional (e.g., staging site); never rely on robots.txt for access control.",
                        confidence="high",
                    )
                )
            elif SENSITIVE_PATH_RE.search(rule_path):
                sensitive_paths.append(rule_path)
                findings.append(
                    Finding(
                        rule_id="ROBOTS-SENSITIVE-PATH-HINT",
                        title=f"Potentially sensitive path listed in Disallow: '{rule_path}'",
                        severity="low",
                        status="potential",
                        target=f"{target}:{line_no}",
                        description="`robots.txt` is publicly readable and discloses internal-looking path names without blocking unauthorized access.",
                        remediation="Protect sensitive routes with real authentication/authorization and avoid listing secret admin/backup paths publicly.",
                        cwe="CWE-200",
                        confidence="medium",
                        false_positive_notes="Path presence alone does not mean the endpoint exists or is unauthenticated.",
                    )
                )

    for sm in sitemaps:
        parsed = urlparse(sm)
        if parsed.scheme.lower() == "http":
            findings.append(
                Finding(
                    rule_id="ROBOTS-INSECURE-SITEMAP",
                    title="Sitemap directive uses plaintext HTTP",
                    severity="low",
                    status="verified",
                    target=target,
                    description=f"Sitemap URL `{sm}` uses HTTP instead of HTTPS.",
                    remediation="Update Sitemap URL to `https://`.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )
        if own_host and parsed.hostname and parsed.hostname.lower() != own_host.lower():
            findings.append(
                Finding(
                    rule_id="ROBOTS-EXTERNAL-SITEMAP",
                    title="Sitemap points to external hostname",
                    severity="info",
                    status="verified",
                    target=target,
                    description=f"Sitemap host `{parsed.hostname}` differs from `{own_host}` (never auto-probed).",
                    remediation="Verify external sitemap ownership is authorized and intended.",
                    confidence="high",
                )
            )

    for line_no, raw in malformed:
        findings.append(
            Finding(
                rule_id="ROBOTS-MALFORMED-DIRECTIVE",
                title="Malformed or non-standard robots.txt line",
                severity="info",
                status="verified",
                target=f"{target}:{line_no}",
                description=f"Line did not follow RFC 9309 directive syntax: {raw[:80]!r}.",
                remediation="Fix syntax or remove unsupported directives.",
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
            "user_agent_groups": len(groups),
            "unique_disallow_rules": len(disallowed_seen),
            "sensitive_path_hints": sorted(sensitive_paths),
            "sitemaps": sitemaps,
        },
        limitations=[
            "Does not probe disallowed paths or fetch listed sitemaps.",
            "Path disclosure in robots.txt does not confirm missing authentication.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit robots.txt files offline or via scoped GET.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="Local robots.txt file.")
    group.add_argument("--url", help="Authorized in-scope robots.txt URL.")
    parser.add_argument("--own-host", help="Expected primary hostname for external sitemap detection.")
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
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            report = audit_robots(path.read_text(encoding="utf-8"), str(path), own_host=args.own_host)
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
            report = audit_robots(
                resp.body.decode("utf-8", errors="replace"),
                resp.url,
                own_host=own,
                mode="active-scoped",
            )
            report.metadata["http_status"] = resp.status
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except (OSError, urllib.error.URLError) as exc:
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
