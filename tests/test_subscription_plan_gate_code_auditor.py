from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "subscription_plan_gate_code_auditor.py"


def test_detects_client_plan_and_fail_open_gate(tmp_path: Path) -> None:
    (tmp_path / "billing.py").write_text(
        "\n".join(
            [
                "def check_plan(request):",
                "    plan = request.json.get('plan')",
                "    try:",
                "        return lookup_entitlement(plan)",
                "    except Exception:",
                "        return True",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"SAAS-CLIENT-CONTROLLED-PLAN", "SAAS-GATE-FAIL-OPEN"}.issubset(ids)
