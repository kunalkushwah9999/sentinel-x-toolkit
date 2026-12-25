from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "sentinelx_release_health_audit.py"


def test_detects_missing_test_missing_script_and_orphan(tmp_path: Path) -> None:
    (tmp_path / "scripts" / "01_test").mkdir(parents=True)
    (tmp_path / "tests").mkdir()
    (tmp_path / "scripts" / "01_test" / "good.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_good.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    (tmp_path / "scripts" / "01_test" / "orphan.py").write_text("x = 2\n", encoding="utf-8")
    (tmp_path / "INVENTORY.md").write_text(
        "\n".join(
            [
                "| 1 | `good.py` | Offline | ok | Tested |",
                "| 2 | `missing.py` | Offline | gone | Tested |",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"REPO-MISSING-TESTED-SCRIPT", "REPO-MISSING-UNIT-TEST", "REPO-ORPHAN-SCRIPT"}.issubset(ids)
