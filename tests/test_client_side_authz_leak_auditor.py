from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "client_side_authz_leak_auditor.py"


def test_detects_client_authz_patterns(tmp_path: Path) -> None:
    src = tmp_path / "app.tsx"
    src.write_text(
        "\n".join(
            [
                "const admin = localStorage.getItem('isAdmin');",
                "if (user.role === 'admin') { fetch('/api/admin/users'); }",
                "const bypassAuth = true;",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(src), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "CLIENT-AUTHZ-STORAGE-ROLE",
        "CLIENT-AUTHZ-ROLE-CHECK",
        "CLIENT-AUTHZ-ADMIN-ENDPOINT",
        "CLIENT-AUTHZ-BYPASS-FLAG",
    }.issubset(ids)
