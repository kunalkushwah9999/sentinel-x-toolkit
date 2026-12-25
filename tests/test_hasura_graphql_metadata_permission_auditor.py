from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "hasura_graphql_metadata_permission_auditor.py"


def test_detects_hasura_anon_wildcard_and_empty_filter(tmp_path: Path) -> None:
    p = tmp_path / "orders.json"
    p.write_text(
        json.dumps(
            {
                "table": {"name": "orders"},
                "insert_permissions": [{"role": "anonymous", "permission": {"columns": "*", "check": {}}}],
                "delete_permissions": [{"role": "user", "permission": {"filter": {}}}],
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"HASURA-ANON-PERMISSION", "HASURA-WILDCARD-COLUMNS", "HASURA-EMPTY-WRITE-FILTER"}.issubset(ids)
