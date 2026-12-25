from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "websocket_auth_origin_code_auditor.py"


def test_detects_ws_wildcard_no_origin_no_auth_and_room_join(tmp_path: Path) -> None:
    bad = tmp_path / "ws.js"
    bad.write_text(
        "\n".join(
            [
                "const io = socket.io(server, { cors: { origin: '*' } });",
                "io.on('connection', (socket) => {",
                "  socket.on('join', (data) => socket.join(data.room));",
                "});",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "WS-WILDCARD-ORIGIN",
        "WS-UNCHECKED-ROOM-JOIN",
        "WS-NO-ORIGIN-VALIDATION",
        "WS-NO-HANDSHAKE-AUTH",
    }.issubset(ids)

    good = tmp_path / "ws_ok.js"
    good.write_text(
        "new WebSocketServer({ verifyClient: (i) => allowedOrigins.has(i.req.headers.origin) }); io.use(jwt.verify);\n",
        encoding="utf-8",
    )
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []
