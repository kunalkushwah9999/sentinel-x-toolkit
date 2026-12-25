from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/rbac_policy_matrix_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_wildcards_sod_cycles_and_sensitive_nonadmin_perms(tmp_path: Path) -> None:
    pol = {
        "roles": {
            "viewer": {"permissions": ["*"], "inherits": ["ghost"]},
            "clerk": {"permissions": ["payments:create", "payments:approve", "users:delete", "docs:*"]},
            "a": {"permissions": [], "inherits": ["b"]},
            "b": {"permissions": [], "inherits": ["a"]},
        }
    }
    p = tmp_path / "rbac.json"
    p.write_text(json.dumps(pol), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "RBAC-FULL-WILDCARD",
        "RBAC-UNKNOWN-PARENT-ROLE",
        "RBAC-SCOPED-WILDCARD",
        "RBAC-SENSITIVE-NONADMIN-PERM",
        "RBAC-SOD-CONFLICT",
        "RBAC-INHERITANCE-CYCLE",
    } <= rules
