from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "frontend_oauth_token_storage_auditor.py"


def test_detects_spa_token_storage_anti_patterns(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        "\n".join(
            [
                "localStorage.setItem('access_token', tok);",
                "document.cookie = 'jwt=' + tok;",
                "const t = window.location.hash.match(/access_token=([^&]+)/);",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"SPA-TOKEN-WEBSTORAGE", "SPA-TOKEN-DOC-COOKIE", "SPA-TOKEN-LOCATION-HASH"}.issubset(ids)
