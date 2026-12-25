from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_websocket_origin_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_ws_cleartext_query_token_missing_origin_and_redacts_values(tmp_path: Path) -> None:
    js = tmp_path / "socket.js"
    js.write_text(
        "\n".join([
            "const s1 = new WebSocket('ws://api.example.test/live?token=RAW_WS_SECRET_42');",
            "const s2 = new WebSocket('ws://127.0.0.1:9000/dev');",
            "const wss = new WebSocketServer({ port: 8080 });",
            "const io = socketIO(server, { cors: { origin: '*' } });",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(js), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "RAW_WS_SECRET_42" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"WS-INSECURE-CLEARTEXT", "WS-TOKEN-IN-QUERY", "WS-SERVER-NO-ORIGIN-CHECK", "WS-CORS-WILDCARD-ORIGIN"} <= rules
    assert not any("127.0.0.1" in f["evidence"].get("endpoint", "") for f in json.loads(res.stdout)["findings"])
