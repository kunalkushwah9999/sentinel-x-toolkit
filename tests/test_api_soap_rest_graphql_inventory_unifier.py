from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_soap_rest_graphql_inventory_unifier.py"


def test_unifies_rest_graphql_and_soap_into_one_inventory(tmp_path: Path) -> None:
    oas = tmp_path / "api.json"
    oas.write_text(json.dumps({"openapi": "3.0.3", "paths": {"/orders": {"get": {"security": [{"b": []}]}, "post": {}}}}), encoding="utf-8")
    gql = tmp_path / "schema.graphql"
    gql.write_text("type Query {\n  me: String @authenticated\n}\ntype Mutation {\n  deleteOrder(id: ID!): Boolean\n}\n", encoding="utf-8")
    wsdl = tmp_path / "svc.wsdl"
    wsdl.write_text('<definitions><portType><operation name="GetInvoice"/></portType></definitions>', encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--openapi", str(oas), "--graphql", str(gql), "--wsdl", str(wsdl), "--format", "json"], capture_output=True, text=True)
    assert proc.returncode == 0
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["total_operations"] == 5
    assert meta["by_protocol"] == {"rest": 2, "graphql": 2, "soap": 1}
    assert meta["undeclared_auth_count"] == 3
