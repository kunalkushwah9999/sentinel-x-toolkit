from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "tauri_webview_config_auditor.py"


def test_detects_tauri_config_risks(tmp_path: Path) -> None:
    cfg = {
        "tauri": {
            "security": {"csp": None, "dangerousDisableAssetCspModification": True},
            "allowlist": {
                "shell": {"all": True},
                "fs": {"scope": ["**"]},
                "http": {"scope": ["https://**"]},
            },
        }
    }
    p = tmp_path / "tauri.conf.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "TAURI-CSP-DISABLED",
        "TAURI-CSP-MOD-DISABLED",
        "TAURI-SHELL-ALL",
        "TAURI-FS-BROAD-SCOPE",
        "TAURI-HTTP-BROAD-SCOPE",
    }.issubset(ids)
