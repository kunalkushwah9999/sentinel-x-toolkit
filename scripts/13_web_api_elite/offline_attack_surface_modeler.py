#!/usr/bin/env python3
"""Offline web attack-surface & trust-boundary modeler (zero network, zero payloads!).

100% original implementation inspired conceptually by the model-before-testing workflow:
synthesizes local exported artifacts (HTML, JS bundles, HAR, OpenAPI, `robots.txt`, `sitemap.xml`)
into a single ranked, redacted attack-surface handover JSON (+ optional Markdown summary):
- Hosts, technologies/frameworks hinted by bundle/header tokens
- REST, GraphQL, SOAP, and WebSocket routes & privileged/admin paths
- Parameter names (all values discarded!)
- Auth/identity boundary indicators (JWT, OAuth/OIDC, SAML, session cookies, API keys)
- Ranked trust-boundary review priorities BEFORE any authorized manual testing begins

Usage example:
    python3 scripts/13_web_api_elite/offline_attack_surface_modeler.py \
        --input ./local_assets --format json --markdown-output surface.md

Limitations & false-positive notes:
- Purely offline passive synthesis; never crawls, fetches, or probes live URLs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    atomic_write_text,
    configure_logging,
    emit_report,
    utc_now_iso,
)

TOOL_NAME = "offline_attack_surface_modeler"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
ROUTE_RE = re.compile(r"""['"](/(?:api|v\d+|graphql|soap|wsdl|admin|internal|auth|oauth|saml|account|billing|checkout|upload|export|webhook)[A-Za-z0-9_./{}:-]*)['"]""", re.I)
TECH_HINTS = {
    "react": re.compile(r"(?:__REACT|react-dom|dangerouslySetInnerHTML)", re.I),
    "nextjs": re.compile(r"(?:__NEXT_DATA__|_next/static)", re.I),
    "angular": re.compile(r"(?:ng-version|angular\.core)", re.I),
    "vue": re.compile(r"(?:__VUE__|v-html)", re.I),
    "graphql": re.compile(r"(?:__typename|/graphql|ApolloClient|operationName)", re.I),
    "soap": re.compile(r"(?:wsdl|soap:Envelope|xmlns:soap)", re.I),
    "oauth_oidc": re.compile(r"(?:openid-configuration|code_challenge|authorization_code)", re.I),
    "saml": re.compile(r"(?:SAMLResponse|SAMLRequest|AssertionConsumerService)", re.I),
    "jwt": re.compile(r"(?:Authorization:\s*Bearer|id_token|access_token)", re.I),
    "websocket": re.compile(r"(?:wss?://|socket\.io|new WebSocket)", re.I),
}
PRIV_WORDS = ("admin", "internal", "billing", "checkout", "oauth", "saml", "upload", "export", "webhook", "graphql", "soap")


def model_directory(target: Path) -> tuple[ToolReport, str]:
    started = utc_now_iso()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target).parts) and p.is_file()
    ]
    hosts: set[str] = set()
    routes: set[str] = set()
    params: set[str] = set()
    tech_hits: Counter[str] = Counter()

    for fp in files:
        if fp.stat().st_size > 2_000_000:
            continue
        suf = fp.suffix.lower()
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        if suf == ".har":
            try:
                har = json.loads(txt)
                for e in ((har.get("log") or {}).get("entries") or []):
                    url = str(((e.get("request") or {}).get("url")) or "")
                    pr = urlparse(url)
                    if pr.hostname:
                        hosts.add(pr.hostname.lower())
                    if pr.path:
                        routes.add(pr.path)
                    for k, _ in parse_qsl(pr.query):
                        params.add(k)
            except json.JSONDecodeError:
                pass
        elif suf == ".json" and ('"openapi"' in txt or '"swagger"' in txt):
            try:
                spec = json.loads(txt)
                for pkey in (spec.get("paths") or {}):
                    routes.add(str(pkey))
            except json.JSONDecodeError:
                pass
        elif fp.name.lower() == "robots.txt":
            for ln in txt.splitlines():
                if ":" in ln and ln.lower().startswith(("disallow", "allow")):
                    rp = ln.split(":", 1)[1].strip()
                    if rp.startswith("/"):
                        routes.add(rp)
        elif suf in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".html", ".htm", ".xml", ".wsdl", ".graphql"}:
            routes.update(ROUTE_RE.findall(txt))
        for tname, pat in TECH_HINTS.items():
            if pat.search(txt):
                tech_hits[tname] += 1

    ranked_routes = []
    for r in sorted(routes):
        rl = r.lower()
        score = 10 + sum(15 for w in PRIV_WORDS if w in rl) + (10 if "{" in r or "id" in rl else 0)
        tier = "high" if score >= 35 else ("medium" if score >= 25 else "low")
        ranked_routes.append({"route": r, "priority_score": score, "review_tier": tier})
    ranked_routes.sort(key=lambda x: (-x["priority_score"], x["route"]))

    meta: dict[str, Any] = {
        "files_analyzed": len(files),
        "hosts_observed": sorted(hosts),
        "technologies_detected": dict(tech_hits.most_common()),
        "unique_routes": len(ranked_routes),
        "unique_param_names": sorted(params)[:200],
        "ranked_trust_boundaries": ranked_routes[:100],
        "values_redacted": True,
    }
    md = [
        "# Offline Web Attack-Surface Model",
        "",
        f"- Files analyzed: `{len(files)}`",
        f"- Hosts observed: `{', '.join(sorted(hosts)) or 'none'}`",
        f"- Technologies/surfaces: `{dict(tech_hits)}`",
        f"- Unique routes: `{len(ranked_routes)}` | Param names (values stripped): `{len(params)}`",
        "",
        "## Top Ranked Routes for Manual Review",
        "",
        "| Tier | Score | Route |",
        "|---|---:|---|",
    ]
    for it in ranked_routes[:30]:
        md.append(f"| `{it['review_tier'].upper()}` | {it['priority_score']} | `{it['route']}` |")

    report = ToolReport(TOOL_NAME, TOOL_VERSION, "offline-surface-modeler", str(target), started, utc_now_iso(), [], meta, ["Strictly offline passive synthesis; zero network requests or payload generation."])
    return report, "\n".join(md) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build an offline ranked web attack-surface handover model from local assets.")
    parser.add_argument("--input", required=True, help="Local directory or file (HTML/JS/HAR/OpenAPI/robots/WSDL).")
    parser.add_argument("--markdown-output", help="Optional Markdown summary output path.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report, md = model_directory(target)
        if args.markdown_output:
            atomic_write_text(args.markdown_output, md)
        emit_report(report, fmt=args.format, output_path=args.output)
        return EXIT_OK
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
