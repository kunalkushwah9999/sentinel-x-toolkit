#!/usr/bin/env python3
"""Offline CNAME export reviewer for stale/deprovisioned third-party hosting targets.

Strictly **offline passive review** (ZERO DNS queries, ZERO HTTP requests, ZERO takeover claims!):
Reads local CSV (`host,cname`) or JSON (`[{"host": ..., "cname": ...}]`) DNS exports and flags
records pointing at commonly unclaimed SaaS/PaaS suffixes so asset owners can confirm ownership
internally before retiring DNS records!

Usage example:
    python3 scripts/13_web_api_elite/subdomain_takeover_cname_offline_checker.py \
        --input dns_cnames.csv --format json

Limitations & false-positive notes:
- A CNAME pointing to a SaaS provider does NOT imply it is unclaimed; always confirm ownership
  in your DNS/SaaS admin console (status kept strictly 'potential').
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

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

TOOL_NAME = "subdomain_takeover_cname_offline_checker"
TOOL_VERSION = "0.1.0"
WATCHED_SUFFIXES: dict[str, str] = {
    ".github.io": "GitHub Pages",
    ".herokuapp.com": "Heroku",
    ".azurewebsites.net": "Azure App Service",
    ".myshopify.com": "Shopify",
    ".fastly.net": "Fastly",
    ".zendesk.com": "Zendesk",
    ".ghost.io": "Ghost",
    ".pantheonsite.io": "Pantheon",
    ".s3.amazonaws.com": "Amazon S3",
    ".netlify.app": "Netlify",
    ".vercel.app": "Vercel",
}


def _load_records(path: Path) -> list[tuple[str, str]]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("JSON input must be a list of {host, cname} objects.")
        return [(str(r.get("host") or "").strip(), str(r.get("cname") or "").strip().rstrip(".")) for r in data if isinstance(r, dict)]
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return [(str(r.get("host") or "").strip(), str(r.get("cname") or "").strip().rstrip(".")) for r in reader]


def audit_cnames(records: list[tuple[str, str]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for host, cname in records:
        cl = cname.lower()
        for suffix, svc in WATCHED_SUFFIXES.items():
            if cl.endswith(suffix):
                findings.append(
                    Finding(
                        rule_id="DNS-CNAME-SAAS-REVIEW",
                        title=f"CNAME '{host}' points to {svc} ({cname}) — verify service still owned",
                        severity="low",
                        status="potential",
                        target=host or cname,
                        description=f"If the {svc} resource is deprovisioned while this CNAME remains, subdomain takeover risk arises.",
                        remediation=f"Confirm active ownership of `{cname}` inside {svc} or remove the stale DNS record immediately.",
                        cwe="CWE-284",
                        confidence="low",
                        evidence={"cname": cname, "provider": svc},
                        false_positive_notes="Active, claimed SaaS resources match identically; verify internally in DNS/SaaS inventory.",
                    )
                )
                break
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-dns-export", target, started, utc_now_iso(), findings, {"records_reviewed": len(records)}, ["Purely offline DNS export review; zero network/DNS lookups performed."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Review local DNS CNAME exports offline for stale SaaS targets.")
    parser.add_argument("--input", required=True, help="CSV (host,cname) or JSON file.")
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
        report = audit_cnames(_load_records(path), str(path))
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
