from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "dns_rebinding_ssrf_guard_auditor.py"


def test_detects_string_only_ssrf_guard_and_redirects(tmp_path: Path) -> None:
    f = tmp_path / "fetch.py"
    f.write_text("if '127.0.0.1' in url or 'localhost' in url: raise ValueError()\nreturn requests.get(url)\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"SSRF-STRING-ONLY-BLOCKLIST", "SSRF-REDIRECT-FOLLOW-ENABLED"}.issubset(ids)
