from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "multi_tenant_cache_key_auditor.py"


def test_detects_unscoped_cache_key_and_unsafe_deser(tmp_path: Path) -> None:
    f = tmp_path / "cache.py"
    f.write_text(
        "\n".join(
            [
                "data = cache.get('profile:latest')",
                "obj = pickle.loads(redis.get('item'))",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"CACHE-KEY-MISSING-TENANT-SCOPE", "CACHE-UNSAFE-DESER"}.issubset(ids)
