from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/burp_request_param_profiler.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_profiles_query_and_json_params_and_redacts_values(tmp_path: Path) -> None:
    req = tmp_path / "req.txt"
    req.write_text(
        "POST /api/orders?api_key=RAWKEY99&next=/home HTTP/1.1\n"
        "Host: app.example.test\n"
        "Content-Type: application/json\n\n"
        '{"price":1,"role":"admin","order_id":42,"callback_url":"https://x.test"}',
        encoding="utf-8",
    )
    res = _run("--input", str(req), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "RAWKEY99" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"PARAM-PROF-MONEY-FIELD", "PARAM-PROF-PRIV-TENANT-FIELD", "PARAM-PROF-CRED-IN-QUERY"} <= rules
