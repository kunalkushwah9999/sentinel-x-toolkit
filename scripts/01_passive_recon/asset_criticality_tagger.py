#!/usr/bin/env python3
"""Tag asset inventories by criticality tier, environment, and exposure using YAML/JSON rules.

Helps defenders and authorized bug-bounty programs prioritize high-impact in-scope assets
(e.g., auth/payment/admin APIs) over static marketing pages.

Rule format (JSON/YAML):
    {
      "rules": [
        {"pattern": "^(auth|login|sso|pay|api)\\.", "tier": "tier0", "env": "prod", "tags": ["high-value"]}
      ]
    }

Usage example:
    python3 scripts/01_passive_recon/asset_criticality_tagger.py \
        --assets assets.txt --rules rules.json --format json

Limitations & false-positive notes:
- Built-in default rules run when `--rules` is omitted; always customize for your org naming scheme.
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

TOOL_NAME = "asset_criticality_tagger"
TOOL_VERSION = "0.1.0"

DEFAULT_RULES: list[dict[str, Any]] = [
    {"pattern": r"(?:^|[.-])(auth|sso|oauth|idp|login|payments?|billing|checkout|vault|admin)(?:[.-]|$)", "tier": "tier0", "tags": ["high-impact"]},
    {"pattern": r"(?:^|[.-])(api|graphql|gateway|mobile|app|portal|dashboard)(?:[.-]|$)", "tier": "tier1", "tags": ["core-app"]},
    {"pattern": r"(?:^|[.-])(staging|stage|uat|qa|dev|sandbox|beta|preview)(?:[.-]|$)", "env": "non-prod", "tags": ["non-prod"]},
    {"pattern": r"(?:^|[.-])(blog|docs|status|marketing|www|cdn|static)(?:[.-]|$)", "tier": "tier3", "tags": ["low-sensitivity"]},
]


def _load_rules(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return DEFAULT_RULES
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    rules = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(rules, list):
        raise ValueError("Rules file must be a list or {'rules': [...]}.")
    return rules


def _load_assets(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            return [str(x.get("host") or x.get("asset") or x) if isinstance(x, dict) else str(x) for x in data]
        return [str(x) for x in (data.get("assets") or [])]
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def tag_assets(assets: list[str], rules: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    compiled = [(re.compile(str(r["pattern"]), re.I), r) for r in rules if isinstance(r, dict) and r.get("pattern")]
    tagged: list[dict[str, Any]] = []
    findings: list[Finding] = []
    tier_counts: dict[str, int] = {}

    for raw in sorted(set(a.strip().lower() for a in assets if a.strip())):
        tier = "tier2"
        env = "prod"
        tags: set[str] = set()
        for pat, rule in compiled:
            if pat.search(raw):
                if rule.get("tier"):
                    if tier == "tier2" or str(rule["tier"]) < tier:
                        tier = str(rule["tier"])
                if rule.get("env"):
                    env = str(rule["env"])
                for t in rule.get("tags") or []:
                    tags.add(str(t))
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        tagged.append({"asset": raw, "tier": tier, "env": env, "tags": sorted(tags)})
        if tier == "tier0" and env == "non-prod":
            findings.append(Finding("ASSET-TIER0-NONPROD", f"High-impact naming on non-prod asset '{raw}'", "medium", "informational", raw, "Verify non-prod auth/billing/admin endpoints enforce strong access controls and use synthetic data only.", "Restrict non-prod access via VPN/SSO allowlists.", "CWE-489", "medium", evidence={"tier": tier, "env": env, "tags": sorted(tags)}))

    tagged.sort(key=lambda x: (x["tier"], x["asset"]))
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"assets_tagged": len(tagged), "tier_counts": dict(sorted(tier_counts.items())), "assets": tagged},
        limitations=["Relies on naming conventions and supplied rules; verify business criticality with asset owners."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Tag asset inventories by criticality tier and environment offline.")
    parser.add_argument("--assets", required=True, help="TXT or JSON asset list.")
    parser.add_argument("--rules", help="Optional JSON/YAML tagging rules.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    apath = Path(args.assets)
    rpath = Path(args.rules) if args.rules else None
    if not apath.is_file() or (rpath and not rpath.is_file()):
        logger.error("Required input file not found.")
        return EXIT_INPUT_ERROR
    try:
        report = tag_assets(_load_assets(apath), _load_rules(rpath), str(apath))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, re.error, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
