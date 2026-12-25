from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "well_known_exposure_catalog_auditor.py"


def test_flags_sensitive_200_and_downgrades_spa_html_fallback(tmp_path: Path) -> None:
    data = [
        {"url": "https://a.example.test/.env", "status": 200, "content_type": "text/plain"},
        {"url": "https://a.example.test/.git/HEAD", "status": 200, "content_type": "text/html"},
        {"url": "https://a.example.test/backup.sql", "status": 404, "content_type": "text/plain"},
    ]
    p = tmp_path / "log.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    assert len(findings) == 2
    by_tgt = {f["target"]: f for f in findings}
    assert by_tgt["a.example.test/.env"]["status"] == "verified"
    assert by_tgt["a.example.test/.env"]["severity"] == "critical"
    assert by_tgt["a.example.test/.git/HEAD"]["status"] == "potential"
    assert by_tgt["a.example.test/.git/HEAD"]["evidence"]["spa_fallback_hint"] is True
