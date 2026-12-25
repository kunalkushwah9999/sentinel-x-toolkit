from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "redis_couchdb_nosql_sink_auditor.py"


def test_detects_redis_and_couchdb_risks(tmp_path: Path) -> None:
    (tmp_path / "db.py").write_text('redis.eval(f"return {x}")\nu = "redis://cache.internal:6379/0"\n', encoding="utf-8")
    (tmp_path / "couch.js").write_text("db.find(req.body);\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"REDIS-LUA-DYNAMIC", "REDIS-PLAINTEXT-URL", "COUCHDB-RAW-FIND-BODY"}.issubset(ids)
