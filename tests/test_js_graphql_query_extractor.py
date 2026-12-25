from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_graphql_query_extractor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_extracts_ops_and_flags_interp_introspection_and_depth(tmp_path: Path) -> None:
    js = tmp_path / "queries.js"
    js.write_text(
        "\n".join([
            "const Q = gql`query GetSchema { __schema { types { name } } }`;",
            "const M = gql`mutation ResetPasswordAdmin { user(id: \"${userId}\") { a { b { c { d { e { f } } } } } } }`;",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(js), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["operations_extracted"] == 2
    rules = {f["rule_id"] for f in data["findings"]}
    assert {
        "JSGQL-CLIENT-INTROSPECTION",
        "JSGQL-TEMPLATE-INTERPOLATION",
        "JSGQL-SENSITIVE-MUTATION-REF",
        "JSGQL-DEEP-QUERY",
    } <= rules
