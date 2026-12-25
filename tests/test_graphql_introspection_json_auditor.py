from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/graphql_introspection_json_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_cycles_sensitive_fields_mutations_and_unbounded_lists(tmp_path: Path) -> None:
    schema = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {"name": "users", "args": [], "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}}
                        ],
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Mutation",
                        "fields": [
                            {"name": "impersonateUser", "args": [], "type": {"kind": "SCALAR", "name": "Boolean"}}
                        ],
                    },
                    {
                        "kind": "OBJECT",
                        "name": "User",
                        "fields": [
                            {"name": "passwordHash", "args": [], "type": {"kind": "SCALAR", "name": "String"}},
                            {"name": "friends", "args": [], "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}},
                        ],
                    },
                ],
            }
        }
    }
    p = tmp_path / "intro.json"
    p.write_text(json.dumps(schema), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "GQL-INTROSPECTION-ENABLED",
        "GQL-UNBOUNDED-LIST-QUERY",
        "GQL-SENSITIVE-MUTATION",
        "GQL-SENSITIVE-FIELD",
        "GQL-CIRCULAR-TYPE-GRAPH",
    } <= rules
