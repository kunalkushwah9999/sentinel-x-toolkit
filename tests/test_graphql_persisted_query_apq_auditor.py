from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "graphql_persisted_query_apq_auditor.py"


def test_detects_csrf_off_and_unbounded_apq(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "new ApolloServer({ csrfPrevention: false, persistedQueries: { bounded: false } });\n",
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"GQL-CSRF-PREVENTION-OFF", "GQL-APQ-UNBOUNDED-CACHE"}.issubset(ids)
