"""Tests for scripts/04_api_openapi/graphql_query_complexity_analyzer.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("graphql_query_complexity_analyzer", ROOT / "scripts/04_api_openapi/graphql_query_complexity_analyzer.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_graphql_complexity_depth_aliases_cycle_and_batch(tmp_path: Path) -> None:
    q = tmp_path / "abuse.graphql"
    q.write_text(
        """
        query Deep {
          __schema { types { name } }
          a1: user { a { b { c { d { e { f { id } } } } } } }
          a2: user { id }
          a3: user { id }
        }
        fragment A on User { ...B }
        fragment B on User { ...A }
        """,
        encoding="utf-8",
    )
    out = tmp_path / "gq.json"
    rc = MOD.main(["--input", str(q), "--max-depth", "5", "--max-aliases", "2", "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "GQL-DEPTH-EXCEEDED" in rules
    assert "GQL-ALIAS-AMPLIFICATION" in rules
    assert "GQL-FRAGMENT-CYCLE" in rules
    assert "GQL-INTROSPECTION-QUERY" in rules

    batch = tmp_path / "batch.json"
    batch.write_text(json.dumps([{"query": "{ ping }"} for _ in range(7)]), encoding="utf-8")
    out_b = tmp_path / "b.json"
    assert MOD.main(["--input", str(batch), "--format", "json", "--output", str(out_b), "--fail-on-findings"]) == 1
    assert any(f["rule_id"] == "GQL-BATCH-SIZE-HIGH" for f in json.loads(out_b.read_text(encoding="utf-8"))["findings"])
