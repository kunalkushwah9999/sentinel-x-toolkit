from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/auth_log_anomaly_summarizer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_spray_burst_no_lockout_and_anonymizes_pii(tmp_path: Path) -> None:
    events = [
        {"event": "login_failed", "ip": "198.51.100.7", "user": "alice@example.test"},
        {"event": "login_failed", "ip": "198.51.100.7", "user": "bob@example.test"},
        {"event": "login_failed", "ip": "198.51.100.7", "user": "carol@example.test"},
        {"event": "login_failed", "ip": "198.51.100.7", "user": "dave@example.test"},
        {"event": "login_failed", "ip": "203.0.113.9", "user": "eve@example.test"},
        {"event": "login_failed", "ip": "203.0.113.9", "user": "eve@example.test"},
        {"event": "login_failed", "ip": "203.0.113.9", "user": "eve@example.test"},
        {"event": "login_failed", "ip": "203.0.113.9", "user": "eve@example.test"},
        {"event": "login_failed", "ip": "203.0.113.9", "user": "eve@example.test"},
        {"event": "login_success", "ip": "203.0.113.9", "user": "eve@example.test"},
    ]
    p = tmp_path / "auth.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for pii in ("198.51.100.7", "203.0.113.9", "alice@example.test", "eve@example.test"):
        assert pii not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"AUTHLOG-SPRAY-INDICATOR", "AUTHLOG-IP-FAIL-BURST", "AUTHLOG-NO-LOCKOUT-OBSERVED", "AUTHLOG-SUCCESS-AFTER-FAILURES"} <= rules
