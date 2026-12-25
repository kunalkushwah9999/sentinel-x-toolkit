from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "graphql_federation_subgraph_auditor.py"


def test_detects_federation_sensitive_fields_shareable_and_mutations(tmp_path: Path) -> None:
    sdl = tmp_path / "schema.graphql"
    sdl.write_text(
        "\n".join(
            [
                "type User @key(fields: \"id\") {",
                "  id: ID!",
                "  ssn: String @shareable",
                "  role: String @authenticated",
                "}",
                "type Mutation {",
                "  deleteUser(id: ID!): Boolean",
                "  safePing(msg: String): Boolean @requiresScopes(scopes: [[\"ping\"]])",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(sdl), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "GQL-FED-SENSITIVE-FIELD-NO-DIR",
        "GQL-FED-SHAREABLE-SENSITIVE",
        "GQL-FED-SENSITIVE-MUTATION-NO-DIR",
    }.issubset(ids)
