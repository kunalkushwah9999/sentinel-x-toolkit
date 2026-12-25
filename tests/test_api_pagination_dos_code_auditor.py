from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_pagination_dos_code_auditor.py"


def test_flags_unbounded_limit_and_ignores_capped(tmp_path: Path) -> None:
    bad = tmp_path / "bad.py"
    bad.write_text("limit = int(request.args.get('limit', 20))\nrows = Item.query.limit(limit).all()\n", encoding="utf-8")
    good = tmp_path / "ok.py"
    good.write_text("limit = min(int(request.args.get('limit', 20)), 100)\nrows = Item.query.limit(limit).all()\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    targets = [f["target"] for f in json.loads(proc.stdout)["findings"]]
    assert any("bad.py" in t for t in targets)
    assert not any("ok.py" in t for t in targets)
