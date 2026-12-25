from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/typosquat_similarity_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_transposition_and_separator_swap(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.32.0\nreqeusts==1.0.0\nscikit_learn==1.5.0\n", encoding="utf-8")
    res = _run("--input", str(req), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["target"]: f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert "requests" not in rules
    assert rules["reqeusts"] == "TYPOSQUAT-SIMILAR-NAME"
    assert rules["scikit_learn"] == "TYPOSQUAT-SEPARATOR-SWAP"
