from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/entropy_analyzer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_high_entropy_without_echoing_raw_value() -> None:
    secret_like = "aB3$xY9!pQ2@mK7#wR5&vZ8*"
    res = _run("--text", secret_like, "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert secret_like not in res.stdout
    data = json.loads(res.stdout)
    assert data["findings"][0]["rule_id"] == "ENTROPY-HIGH-SAMPLE"

    low = _run("--text", "aaaaaaaaaaaaaaaaaaaa", "--format", "json", "--fail-on-findings")
    assert low.returncode == 0
