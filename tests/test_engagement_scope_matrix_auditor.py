from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "engagement_scope_matrix_auditor.py"


def test_flags_incomplete_governance_fields(tmp_path: Path) -> None:
    p = tmp_path / "scope.json"
    p.write_text(
        json.dumps(
            {
                "approved_domains": ["*.example.test"],
                "rate_limit_rps": 50,
                "allowed_methods": ["GET", "DELETE"],
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--scope", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "SCOPE-NO-AUTH-REF",
        "SCOPE-NO-WINDOW",
        "SCOPE-WILDCARD-NO-EXCLUSIONS",
        "SCOPE-HIGH-RATE-LIMIT",
        "SCOPE-MUTATING-NO-TEST-ACCOUNTS",
    }.issubset(ids)
