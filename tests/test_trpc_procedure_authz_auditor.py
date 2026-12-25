from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "trpc_procedure_authz_auditor.py"


def test_detects_public_mutation_without_input_schema(tmp_path: Path) -> None:
    f = tmp_path / "router.ts"
    f.write_text("export const r = { deleteUser: publicProcedure.mutation(async () => {}) };\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = {x["rule_id"] for x in findings}
    assert {"TRPC-PUBLIC-MUTATION", "TRPC-MUTATION-NO-INPUT-SCHEMA"}.issubset(ids)
    assert any(x["severity"] == "high" for x in findings)
