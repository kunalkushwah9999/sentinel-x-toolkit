from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/basic_auth_usage_detector.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_basic_auth_and_redacts_secrets(tmp_path: Path) -> None:
    (tmp_path / "openapi.json").write_text(
        json.dumps({"openapi": "3.0.3", "components": {"securitySchemes": {"basicAuth": {"type": "http", "scheme": "basic"}}}}),
        encoding="utf-8",
    )
    (tmp_path / "client.py").write_text(
        "hdr = {'Authorization': 'Basic dXNlcjpzZWNyZXQ='}\nurl = 'https://admin:SUPERPASS99@api.example.test'\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text('auth_basic "Restricted";\n', encoding="utf-8")
    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "dXNlcjpzZWNyZXQ=" not in res.stdout
    assert "SUPERPASS99" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"BASICAUTH-OPENAPI-SCHEME", "BASICAUTH-HARDCODED-HEADER", "BASICAUTH-URL-USERINFO", "BASICAUTH-PROXY-CONFIG"} <= rules
