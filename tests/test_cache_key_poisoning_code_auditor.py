from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "cache_key_poisoning_code_auditor.py"


def test_escalates_unkeyed_header_with_public_cache_and_override(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    src.write_text(
        "\n".join(
            [
                "resp.headers['Cache-Control'] = 'public, s-maxage=300'",
                "host = request.headers.get('X-Forwarded-Host')",
                "orig = request.headers.get('X-Original-URL')",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(src), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    by_id = {f["rule_id"]: f for f in findings}
    assert by_id["CACHE-POISON-UNKEYED-HEADER"]["severity"] == "high"
    assert "ROUTING-OVERRIDE-HEADER-TRUST" in by_id
