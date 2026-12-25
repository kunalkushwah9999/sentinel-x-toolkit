#!/usr/bin/env python3
"""Offline multi-protocol API inventory unifier (REST OpenAPI + GraphQL SDL + SOAP WSDL).

Combines all three enterprise API paradigms into one normalized, deduplicated JSON inventory
tagged with protocol (`rest`, `graphql`, `soap`), operation/route name, and declared auth status
so shadow SOAP or GraphQL surfaces are never overlooked (OWASP API9:2023)!

Usage example:
    python3 scripts/13_web_api_elite/api_soap_rest_graphql_inventory_unifier.py \
        --openapi api.json --graphql schema.graphql --wsdl service.wsdl --format json

Limitations & false-positive notes:
- Offline specification aggregation only; runtime gateway auth may differ from declared specs.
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
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    utc_now_iso,
)

TOOL_NAME = "api_soap_rest_graphql_inventory_unifier"
TOOL_VERSION = "0.1.0"
GQL_OP_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:")


def _read_rest(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    global_sec = bool(data.get("security"))
    items = []
    for pkey, pitem in sorted((data.get("paths") or {}).items()):
        if isinstance(pitem, dict):
            for m, op in sorted(pitem.items()):
                if m.lower() in {"get", "post", "put", "patch", "delete"} and isinstance(op, dict):
                    has_auth = bool(op["security"]) if "security" in op else global_sec
                    items.append({"protocol": "rest", "operation": f"{m.upper()} {pkey}", "auth_declared": has_auth, "source": path.name})
    return items


def _read_graphql(path: Path) -> list[dict[str, Any]]:
    items = []
    section = ""
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if re.match(r"^(?:extend\s+)?type\s+Query\b", s):
            section = "Query"
            continue
        if re.match(r"^(?:extend\s+)?type\s+Mutation\b", s):
            section = "Mutation"
            continue
        if re.match(r"^(?:extend\s+)?(?:type|input|interface|enum)\s+", s):
            section = ""
            continue
        if section and not s.startswith("#"):
            m = GQL_OP_RE.match(line)
            if m:
                has_auth = bool(re.search(r"@(?:auth|authenticated|requiresScopes|hasRole)", s, re.I))
                items.append({"protocol": "graphql", "operation": f"{section}.{m.group(1)}", "auth_declared": has_auth, "source": path.name})
    return items


def _read_wsdl(path: Path) -> list[dict[str, Any]]:
    from defusedxml import ElementTree as SafeET

    raw = path.read_text(encoding="utf-8", errors="ignore")
    has_wsse = bool(re.search(r"(?:wsse|wsp:Policy|UsernameToken)", raw, re.I))
    root = SafeET.parse(str(path)).getroot()
    seen = set()
    items = []
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1].lower()
        if tag == "operation" and elem.attrib.get("name"):
            name = elem.attrib["name"]
            if name not in seen:
                seen.add(name)
                items.append({"protocol": "soap", "operation": name, "auth_declared": has_wsse, "source": path.name})
    return items


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Unify REST OpenAPI, GraphQL SDL, and SOAP WSDL into one JSON inventory.")
    parser.add_argument("--openapi", action="append", default=[])
    parser.add_argument("--graphql", action="append", default=[])
    parser.add_argument("--wsdl", action="append", default=[])
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    started = utc_now_iso()
    if not (args.openapi or args.graphql or args.wsdl):
        logger.error("Provide at least one --openapi, --graphql, or --wsdl file.")
        return EXIT_INPUT_ERROR
    try:
        items: list[dict[str, Any]] = []
        for p in args.openapi:
            items.extend(_read_rest(Path(p)))
        for p in args.graphql:
            items.extend(_read_graphql(Path(p)))
        for p in args.wsdl:
            items.extend(_read_wsdl(Path(p)))
        by_proto = {k: sum(1 for x in items if x["protocol"] == k) for k in ("rest", "graphql", "soap")}
        unauth = [x for x in items if not x["auth_declared"]]
        report = ToolReport(TOOL_NAME, TOOL_VERSION, "offline-api-unifier", "multi-protocol", started, utc_now_iso(), [], {"total_operations": len(items), "by_protocol": by_proto, "undeclared_auth_count": len(unauth), "inventory": items}, ["Offline specification aggregation only; XXE-safe defusedxml for WSDL."])
        emit_report(report, fmt=args.format, output_path=args.output)
        return EXIT_OK
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Input error: %s", exc)
        return EXIT_INPUT_ERROR
    except Exception as exc:
        logger.error("Failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
