from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "graphql_subscription_auth_auditor.py"


def test_detects_subscription_auth_topic_and_origin_gaps(tmp_path: Path) -> None:
    f = tmp_path / "sub.ts"
    f.write_text("useServer({ schema }); pubsub.asyncIterator(args.tenantId);\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"GQL-SUB-NO-AUTH", "GQL-SUB-UNSCOPED-TOPIC", "GQL-SUB-NO-ORIGIN-CHECK"}.issubset(ids)
