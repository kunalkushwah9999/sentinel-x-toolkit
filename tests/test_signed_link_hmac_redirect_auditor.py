from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "signed_link_hmac_redirect_auditor.py"


def test_detects_signed_link_flaws(tmp_path: Path) -> None:
    f = tmp_path / "magic_link.py"
    f.write_text("sig = hashlib.md5(url.encode()).hexdigest()\nif sig == provided: pass\nh = sha256(secret + url)\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"SIGNEDLINK-WEAK-HASH", "SIGNEDLINK-NON-CONST-COMPARE", "SIGNEDLINK-NO-EXPIRY", "SIGNEDLINK-NAIVE-HASH-MAC"}.issubset(ids)
