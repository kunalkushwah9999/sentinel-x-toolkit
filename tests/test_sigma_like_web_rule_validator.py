from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "sigma_like_web_rule_validator.py"


def test_flags_missing_fields_unknown_ref_and_bare_wildcard(tmp_path: Path) -> None:
    p = tmp_path / "bad_rule.yml"
    p.write_text("title: Test\nlevel: bogus\ndetection:\n  sel:\n    path: '*'\n  condition: missing_sel\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"SIGMA-MISSING-FIELD", "SIGMA-INVALID-LEVEL", "SIGMA-UNKNOWN-CONDITION-REF", "SIGMA-BARE-WILDCARD"}.issubset(ids)
