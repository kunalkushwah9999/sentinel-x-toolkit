from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "subdomain_takeover_cname_offline_checker.py"


def test_flags_saas_cnames_offline_as_potential(tmp_path: Path) -> None:
    p = tmp_path / "cnames.csv"
    p.write_text("host,cname\ndocs.example.test,org.github.io.\nwww.example.test,lb.internal.example.test.\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    assert len(findings) == 1
    assert findings[0]["status"] == "potential"
    assert findings[0]["evidence"]["provider"] == "GitHub Pages"
