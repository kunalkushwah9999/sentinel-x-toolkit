from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "prototype_pollution_backend_ast_auditor.py"


def test_detects_prototype_pollution_sinks(tmp_path: Path) -> None:
    f = tmp_path / "merge.js"
    f.write_text(
        "\n".join(
            [
                "qs.parse(q, { allowPrototypes: true });",
                "_.merge(cfg, req.body);",
                "target[a][b] = val;",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"PROTO-QS-ALLOW-PROTOTYPES", "PROTO-MERGE-REQ-INPUT", "PROTO-DYNAMIC-NESTED-ASSIGN"}.issubset(ids)
