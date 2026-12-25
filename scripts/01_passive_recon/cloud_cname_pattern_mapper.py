#!/usr/bin/env python3
"""Map third-party SaaS/CDN/hosting CNAME ownership patterns from passive DNS exports offline.

Helps defenders and authorized bug-bounty reviewers inventory external CNAME targets that
warrant **manual deprovisioning checks** for dangling-DNS / subdomain-takeover hygiene —
WITHOUT probing live third-party services or claiming takeover without verification!

Input CSV (`host,cname`) or JSON (`[{"host": ..., "cname": ...}]` or `{host: cname}`).

Usage example:
    python3 scripts/01_passive_recon/cloud_cname_pattern_mapper.py --input cnames.csv --format json

Limitations & false-positive notes:
- Matching a SaaS/CDN CNAME suffix does NOT mean a subdomain is dangling or vulnerable!
  Always verify internally via your DNS/asset console whether the target resource is still claimed.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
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

TOOL_NAME = "cloud_cname_pattern_mapper"
TOOL_VERSION = "0.1.0"

PROVIDER_PATTERNS: tuple[tuple[str, str, str], ...] = (
    (".github.io", "GitHub Pages", "Confirm custom-domain binding exists in org repository settings."),
    (".s3.amazonaws.com", "AWS S3", "Confirm bucket ownership and delete stale CNAME records after decommissioning."),
    (".s3-website", "AWS S3 Website", "Confirm bucket still exists in owned AWS account."),
    (".cloudfront.net", "AWS CloudFront", "Verify distribution alternate domain name (CNAME) remains active."),
    (".azurewebsites.net", "Azure App Service", "Confirm App Service hostname binding is claimed."),
    (".cloudapp.azure.com", "Azure Cloud Service", "Verify reserved DNS label remains allocated."),
    (".herokuapp.com", "Heroku", "Confirm Heroku custom domain still attached to owned app."),
    (".netlify.app", "Netlify", "Confirm custom domain attached to owned Netlify site."),
    (".vercel.app", "Vercel", "Confirm domain verified in owned Vercel project."),
    (".pages.dev", "Cloudflare Pages", "Confirm custom domain attached in owned Cloudflare account."),
    (".fastly.net", "Fastly CDN", "Verify Fastly service domain configuration."),
    (".shopify.com", "Shopify", "Confirm storefront domain remains connected."),
    (".myshopify.com", "Shopify", "Confirm storefront domain remains connected."),
    (".zendesk.com", "Zendesk", "Confirm support portal domain mapping."),
    (".readme.io", "ReadMe", "Confirm docs hub custom domain remains claimed."),
    (".wpengine.com", "WP Engine", "Confirm site domain remains active."),
    (".pantheonsite.io", "Pantheon", "Confirm Pantheon site environment exists."),
)


def _load_cnames(path: Path) -> list[tuple[str, str]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            return [(str(k), str(v)) for k, v in data.items()]
        if isinstance(data, list):
            return [(str(r.get("host") or r.get("name") or ""), str(r.get("cname") or r.get("target") or "")) for r in data if isinstance(r, dict)]
        raise ValueError("JSON must be an object or array of {host, cname}.")
    reader = csv.DictReader(io.StringIO(text))
    return [((r.get("host") or r.get("name") or "").strip(), (r.get("cname") or r.get("target") or "").strip()) for r in reader]


def map_cnames(pairs: list[tuple[str, str]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    mapped: list[dict[str, str]] = []

    for host, cname in pairs:
        h = host.strip().lower().rstrip(".")
        c = cname.strip().lower().rstrip(".")
        if not h or not c:
            continue
        matched = next(((prov, note) for suffix, prov, note in PROVIDER_PATTERNS if suffix in c), None)
        if matched:
            prov, note = matched
            mapped.append({"host": h, "cname": c, "provider": prov})
            findings.append(
                Finding(
                    rule_id="CNAME-EXTERNAL-SAAS-REVIEW",
                    title=f"'{h}' points to external provider '{prov}' ({c})",
                    severity="info",
                    status="potential",
                    target=h,
                    description=(
                        f"External CNAME target matches {prov}. This is NOT a confirmed dangling record; "
                        "verify asset ownership and active resource binding in your provider console."
                    ),
                    remediation=f"{note} Remove obsolete CNAME records promptly when retiring external services.",
                    cwe="CWE-350",
                    confidence="low",
                    evidence={"cname": c, "provider": prov},
                    false_positive_notes="Active, properly claimed SaaS/CDN domains match this informational inventory rule.",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"cnames_checked": len(pairs), "provider_matches": len(mapped), "mapped": mapped},
        limitations=["Passive offline mapping only; never probes CNAME destinations or checks claim status."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Map third-party SaaS/CDN CNAME patterns from passive DNS exports.")
    parser.add_argument("--input", required=True, help="CSV (host,cname) or JSON export file.")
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
        report = map_cnames(_load_cnames(path), str(path))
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
