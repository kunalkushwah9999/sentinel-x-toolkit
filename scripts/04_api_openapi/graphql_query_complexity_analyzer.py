#!/usr/bin/env python3
"""Pure-stdlib GraphQL query complexity & abuse-surface analyzer (offline).

Tokenizes GraphQL query documents (`.graphql` or JSON `{"query": "..."}` / batched
array of operations) to measure:
- Maximum selection-set nesting depth (default limit: 8).
- Total field count & alias count (alias-amplification DoS risk).
- Directive count & batch operation count.
- Circular fragment spreads (`fragment A on T { ...B } fragment B on T { ...A }`).
- Introspection queries (`__schema`, `__type`).

Usage example:
    python3 scripts/04_api_openapi/graphql_query_complexity_analyzer.py --input query.graphql --format json

Limitations & false-positive notes:
- Token-based analyzer does not weight fields against a live GraphQL schema cost map.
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

TOOL_NAME = "graphql_query_complexity_analyzer"
TOOL_VERSION = "0.1.0"
TOKEN_RE = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|#[^\n]*|\.\.\.|[{}():@=,!$&\[\]]|[A-Za-z_][A-Za-z0-9_]*|-?\d+(?:\.\d+)?')


def _tokenize(query: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(query) if not t.startswith("#") and not t.startswith('"')]


def analyze_single_query(query: str) -> dict[str, Any]:
    tokens = _tokenize(query)
    depth = 0
    max_depth = 0
    field_count = 0
    alias_count = 0
    directive_count = 0
    paren_depth = 0
    has_introspection = False
    frag_refs: dict[str, set[str]] = {}
    cur_frag: str | None = None
    in_header = False

    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "(":
            paren_depth += 1
        elif tok == ")" and paren_depth > 0:
            paren_depth -= 1
        elif tok == "{":
            depth += 1
            max_depth = max(max_depth, depth)
            in_header = False
        elif tok == "}":
            if depth > 0:
                depth -= 1
            if depth == 0:
                cur_frag = None
        elif tok == "@":
            directive_count += 1
        elif tok == "fragment" and depth == 0 and i + 1 < n:
            cur_frag = tokens[i + 1]
            frag_refs.setdefault(cur_frag, set())
            in_header = True
            i += 1
        elif tok in {"query", "mutation", "subscription"} and depth == 0:
            in_header = True
        elif tok == "..." and i + 1 < n and tokens[i + 1] != "on":
            target_frag = tokens[i + 1]
            if cur_frag:
                frag_refs.setdefault(cur_frag, set()).add(target_frag)
            i += 1
        elif depth > 0 and paren_depth == 0 and not in_header and re.match(r"^[A-Za-z_]", tok):
            if tok in {"__schema", "__type"}:
                has_introspection = True
            if i + 1 < n and tokens[i + 1] == ":":
                alias_count += 1
            elif i > 0 and tokens[i - 1] == ":":
                field_count += 1
            else:
                field_count += 1
        i += 1

    # Detect circular fragment spreads
    cycles: list[str] = []

    def dfs(node: str, stack: list[str]) -> None:
        for nxt in frag_refs.get(node, ()):
            if nxt in stack:
                cycles.append("->".join([*stack[stack.index(nxt) :], nxt]))
            elif nxt in frag_refs:
                dfs(nxt, [*stack, nxt])

    for fn in list(frag_refs):
        dfs(fn, [fn])

    return {
        "max_depth": max_depth,
        "field_count": field_count,
        "alias_count": alias_count,
        "directive_count": directive_count,
        "has_introspection": has_introspection,
        "fragment_cycles": sorted(set(cycles)),
    }


def evaluate_graphql(
    queries: list[str],
    target: str,
    *,
    max_depth_limit: int = 8,
    max_aliases_limit: int = 10,
    max_fields_limit: int = 100,
    max_batch_limit: int = 5,
) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    metrics: list[dict[str, Any]] = []

    if len(queries) > max_batch_limit:
        findings.append(Finding("GQL-BATCH-SIZE-HIGH", f"GraphQL batch contains {len(queries)} operations (limit={max_batch_limit})", "medium", "verified", target, "Large batched requests can multiply server compute and bypass naive HTTP rate limiting.", "Cap batch size or disable HTTP array batching.", "CWE-770", "high"))

    for idx, q in enumerate(queries, 1):
        m = analyze_single_query(q)
        metrics.append({"op_index": idx, **m})
        loc = f"{target}[op#{idx}]"
        if m["max_depth"] > max_depth_limit:
            findings.append(Finding("GQL-DEPTH-EXCEEDED", f"Query depth ({m['max_depth']}) exceeds limit ({max_depth_limit})", "medium", "verified", loc, "Deeply nested GraphQL selections risk CPU/memory exhaustion.", "Enforce a strict query-depth limit middleware.", "CWE-400", "high"))
        if m["alias_count"] > max_aliases_limit:
            findings.append(Finding("GQL-ALIAS-AMPLIFICATION", f"Query uses {m['alias_count']} aliases (limit={max_aliases_limit})", "medium", "verified", loc, "Excessive aliases can amplify resolver execution or bypass per-request rate limits.", "Limit alias counts and enforce query-cost budgets.", "CWE-770", "high"))
        if m["field_count"] > max_fields_limit:
            findings.append(Finding("GQL-FIELD-COUNT-HIGH", f"Query requests {m['field_count']} fields (limit={max_fields_limit})", "low", "verified", loc, "Large selection sets increase payload and resolver overhead.", "Enforce query-complexity budgets.", "CWE-400", "high"))
        if m["fragment_cycles"]:
            findings.append(Finding("GQL-FRAGMENT-CYCLE", f"Circular fragment spread detected: {m['fragment_cycles']}", "high", "verified", loc, "Cyclic fragments violate the GraphQL spec and can crash naive parsers.", "Reject queries containing fragment cycles during validation.", "CWE-674", "high"))
        if m["has_introspection"]:
            findings.append(Finding("GQL-INTROSPECTION-QUERY", "Query invokes schema introspection (__schema/__type)", "info", "verified", loc, "Verify introspection is intentionally enabled for this environment.", "Disable introspection in production unless serving a public API explorer.", "CWE-200", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"operation_count": len(queries), "operations": metrics},
        limitations=["Does not integrate live schema field-cost multipliers."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze GraphQL query depth, aliases, cycles, and batching offline.")
    parser.add_argument("--input", required=True, help="Path to .graphql query file or JSON payload.")
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--max-aliases", type=int, default=10)
    parser.add_argument("--max-fields", type=int, default=100)
    parser.add_argument("--max-batch", type=int, default=5)
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        raw = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".json":
            data = json.loads(raw)
            if isinstance(data, list):
                queries = [str(x.get("query", "")) for x in data if isinstance(x, dict) and x.get("query")]
            elif isinstance(data, dict) and data.get("query"):
                queries = [str(data["query"])]
            else:
                raise ValueError("JSON must be {\"query\": ...} or an array of such objects.")
        else:
            queries = [raw]
        report = evaluate_graphql(
            queries,
            str(path),
            max_depth_limit=args.max_depth,
            max_aliases_limit=args.max_aliases,
            max_fields_limit=args.max_fields,
            max_batch_limit=args.max_batch,
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid GraphQL input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
