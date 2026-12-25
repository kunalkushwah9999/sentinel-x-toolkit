from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "electron_desktop_webview_security_auditor.py"


def test_detects_electron_webview_risks(tmp_path: Path) -> None:
    f = tmp_path / "main.js"
    f.write_text(
        "\n".join(
            [
                "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, webSecurity: false, sandbox: false, allowRunningInsecureContent: true, enableRemoteModule: true } });",
                "shell.openExternal(userUrl);",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "ELECTRON-NODE-INTEGRATION",
        "ELECTRON-NO-CONTEXT-ISOLATION",
        "ELECTRON-WEBSECURITY-OFF",
        "ELECTRON-SANDBOX-OFF",
        "ELECTRON-INSECURE-CONTENT",
        "ELECTRON-REMOTE-MODULE",
        "ELECTRON-OPEN-EXTERNAL-DYNAMIC",
    }.issubset(ids)
