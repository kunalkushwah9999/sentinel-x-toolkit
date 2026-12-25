from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "supabase_rls_policy_sql_auditor.py"


def test_detects_missing_rls_using_true_and_sec_definer(tmp_path: Path) -> None:
    sql = "\n".join(
        [
            "CREATE TABLE orders (id uuid primary key);",
            "CREATE POLICY open_all ON orders FOR ALL USING (true);",
            "CREATE FUNCTION fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END $$;",
        ]
    )
    p = tmp_path / "001.sql"
    p.write_text(sql, encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"RLS-TABLE-NO-ENABLE", "RLS-POLICY-ALWAYS-TRUE", "PG-SECURITY-DEFINER-NO-SEARCH-PATH"}.issubset(ids)
