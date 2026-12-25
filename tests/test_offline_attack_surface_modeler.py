from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "offline_attack_surface_modeler.py"


def test_models_local_assets_into_ranked_surface_and_redacts(tmp_path: Path) -> None:
    secret_q = "TOP_SECRET_QUERY_TOKEN"
    (tmp_path / "app.js").write_text("fetch('/api/admin/users'); const g = '/graphql';\n", encoding="utf-8")
    (tmp_path / "robots.txt").write_text("Disallow: /internal/debug\n", encoding="utf-8")
    (tmp_path / "t.har").write_text(
        json.dumps({"log": {"entries": [{"request": {"url": f"https://app.example.test/api/billing/orders/1?tok={secret_q}"}}]}}),
        encoding="utf-8",
    )
    md = tmp_path / "surface.md"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--markdown-output", str(md), "--format", "json"], capture_output=True, text=True)
    assert proc.returncode == 0
    assert secret_q not in proc.stdout
    meta = json.loads(proc.stdout)["metadata"]
    assert "app.example.test" in meta["hosts_observed"]
    assert "tok" in meta["unique_param_names"]
    assert "graphql" in meta["technologies_detected"]
    routes = [r["route"] for r in meta["ranked_trust_boundaries"]]
    assert "/api/admin/users" in routes and "/internal/debug" in routes
    assert md.is_file()
