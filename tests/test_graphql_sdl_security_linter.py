"""Tests for scripts/04_api_openapi/graphql_sdl_security_linter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("graphql_sdl_security_linter", ROOT / "scripts/04_api_openapi/graphql_sdl_security_linter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_graphql_sdl_lint(tmp_path: Path) -> None:
    sdl = tmp_path / "schema.graphql"
    sdl.write_text(
        """
        type User {
          id: ID!
          passwordHash: String
        }
        type Query {
          users: [User!]!
        }
        type Mutation {
          deleteUser(id: ID!): Boolean
          updateProfile(bio: String): Boolean @auth
        }
        """,
        encoding="utf-8",
    )
    out = tmp_path / "gql.json"
    rc = MOD.main(["--input", str(sdl), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "GQL-SENSITIVE-TYPE-FIELD" in rules
    assert "GQL-UNBOUNDED-LIST-QUERY" in rules
    assert "GQL-MUTATION-NO-AUTH-DIR" in rules
