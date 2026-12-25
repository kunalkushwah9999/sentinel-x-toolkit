from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "burp_scope_json_auditor.py"


def test_flags_overbroad_burp_scope_and_missing_excludes(tmp_path: Path) -> None:
    scope = {
        "target": {
            "scope": {
                "include": [
                    {"enabled": True, "host": ".*", "protocol": "any"},
                    {"enabled": True, "host": "api.example.test", "protocol": "http"},
                ],
                "exclude": [],
            }
        }
    }
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(scope), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "BURP-SCOPE-WILDCARD-ALL",
        "BURP-SCOPE-UNANCHORED-HOST",
        "BURP-SCOPE-UNESCAPED-DOT",
        "BURP-SCOPE-HTTP-ONLY",
        "BURP-SCOPE-MISSING-SAFETY-EXCLUDES",
    }.issubset(ids)
