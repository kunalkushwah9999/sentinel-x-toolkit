from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/abac_condition_linter.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_fail_open_unconditional_tautology_and_client_attr(tmp_path: Path) -> None:
    pol = {
        "default_effect": "allow",
        "rules": [
            {"id": "r1", "effect": "allow", "principal": "*", "resource": "*", "condition": ""},
            {"id": "r2", "effect": "allow", "principal": "user", "resource": "doc", "condition": "true"},
            {"id": "r3", "effect": "allow", "principal": "user", "resource": "doc", "condition": "headers.x-role == 'admin'"},
        ],
    }
    p = tmp_path / "abac.json"
    p.write_text(json.dumps(pol), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "ABAC-FAIL-OPEN-DEFAULT",
        "ABAC-UNCONDITIONAL-ALLOW",
        "ABAC-TAUTOLOGY-CONDITION",
        "ABAC-UNTRUSTED-CLIENT-ATTR",
        "ABAC-WILDCARD-TARGET",
    } <= rules
