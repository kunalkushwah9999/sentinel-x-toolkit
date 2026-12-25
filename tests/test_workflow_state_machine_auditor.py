from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/workflow_state_machine_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_skip_ahead_bypass_and_terminal_resurrection(tmp_path: Path) -> None:
    fsm = {
        "initial": "draft",
        "terminal": ["completed", "refunded"],
        "critical_states": ["paid"],
        "transitions": [
            {"from": "draft", "to": "completed", "roles": ["user"]},
            {"from": "draft", "to": "paid"},
            {"from": "refunded", "to": "draft", "roles": ["admin"]},
        ],
    }
    p = tmp_path / "fsm.json"
    p.write_text(json.dumps(fsm), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"FSM-CRITICAL-STEP-BYPASS", "FSM-TRANSITION-NO-AUTHZ", "FSM-TERMINAL-RESURRECTION"} <= rules
