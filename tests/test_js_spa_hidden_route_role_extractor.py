from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "js_spa_hidden_route_role_extractor.py"


def test_extracts_privileged_client_routes(tmp_path: Path) -> None:
    (tmp_path / "routes.tsx").write_text(
        "const r = [{ path: '/admin/users' }, { path: '/about' }];\n<Route path='/staff/billing' />\nnavigate('/internal/debug');\n",
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    meta = json.loads(proc.stdout)["metadata"]
    assert "/about" in meta["all_routes"]
    assert set(meta["privileged_routes"]) == {"/admin/users", "/staff/billing", "/internal/debug"}
