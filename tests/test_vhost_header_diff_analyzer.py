from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/vhost_header_diff_analyzer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_reflected_host_accepted_unknown_and_drift(tmp_path: Path) -> None:
    fx = {
        "fixtures": [
            {"host": "app.example.test", "status": 200, "headers": {"strict-transport-security": "max-age=31536000"}},
            {"host": "evil.example", "status": 200, "headers": {"location": "https://evil.example/reset"}},
        ]
    }
    p = tmp_path / "fx.json"
    p.write_text(json.dumps(fx), encoding="utf-8")
    res = _run("--input", str(p), "--trusted-host", "app.example.test", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"VHOST-HOST-REFLECTED-IN-HEADER", "VHOST-UNKNOWN-HOST-ACCEPTED", "VHOST-HEADER-DRIFT"} <= rules
