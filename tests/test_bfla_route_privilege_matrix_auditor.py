from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/bfla_route_privilege_matrix_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_missing_auth_on_sensitive_and_write_routes_only(tmp_path: Path) -> None:
    py = tmp_path / "api.py"
    py.write_text(
        "\n".join([
            "@router.delete('/admin/users')",
            "def delete_user(uid: int):",
            "    pass",
            "@router.post('/items')",
            "def create_item():",
            "    pass",
            "@router.delete('/admin/roles')",
            "@require_admin",
            "def delete_role():",
            "    pass",
            "@router.get('/health')",
            "def health():",
            "    return {'ok': True}",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(py), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    fns = {f["evidence"]["function"] for f in findings}
    assert fns == {"delete_user", "create_item"}
    rules = {f["rule_id"] for f in findings}
    assert rules == {"BFLA-SENSITIVE-ROUTE-NO-AUTH", "BFLA-WRITE-ROUTE-NO-AUTH"}
