from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/verbose_banner_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_har_flags_debug_internal_ip_and_inconsistent_version(tmp_path: Path) -> None:
    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://app.example.test/"},
                    "response": {"headers": [{"name": "Server", "value": "nginx/1.25.4"}]},
                },
                {
                    "request": {"url": "https://app.example.test/api/debug"},
                    "response": {
                        "headers": [
                            {"name": "X-Debug-Token", "value": "SECRETDBG123"},
                            {"name": "X-Backend-Server", "value": "10.0.4.22"},
                            {"name": "Authorization", "value": "Bearer NEVERECHO"},
                        ]
                    },
                },
            ]
        }
    }
    p = tmp_path / "cap.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "SECRETDBG123" not in res.stdout
    assert "NEVERECHO" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"BANNER-DEBUG-HEADER-LEAK", "BANNER-INTERNAL-IP-LEAK", "BANNER-VERSION-DISCLOSURE"} <= rules
