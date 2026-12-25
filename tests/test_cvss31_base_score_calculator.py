from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "cvss31_base_score_calculator.py"


def test_calculates_exact_first_cvss31_scores_and_flags_mismatch() -> None:
    # Known FIRST CVSS 3.1 vector: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N == 6.5 (Medium)
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--vector", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "--claimed-severity", "critical", "--format", "json", "--fail-on-findings"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["metadata"]["base_score"] == 6.5
    assert data["metadata"]["severity"] == "medium"
    assert data["findings"][0]["rule_id"] == "CVSS-SEVERITY-MISMATCH"

    # AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H == 9.8 (Critical)
    proc2 = subprocess.run(
        [sys.executable, str(SCRIPT), "--vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "--claimed-severity", "critical", "--format", "json"],
        capture_output=True,
        text=True,
    )
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["metadata"]["base_score"] == 9.8


def test_invalid_vector_exits_2() -> None:
    proc = subprocess.run([sys.executable, str(SCRIPT), "--vector", "INVALID"], capture_output=True, text=True)
    assert proc.returncode == 2
