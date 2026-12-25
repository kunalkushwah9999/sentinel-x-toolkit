from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/json_schema_validator_cli.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_validates_valid_and_invalid_docs(tmp_path: Path) -> None:
    schema = tmp_path / "s.json"
    schema.write_text(json.dumps({"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}, "count": {"type": "integer"}}, "additionalProperties": False}), encoding="utf-8")
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"name": "ok", "count": 3}), encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"count": "wrong", "extra": 1}), encoding="utf-8")

    assert _run("--input", str(good), "--schema", str(schema), "--format", "json", "--fail-on-findings").returncode == 0
    res_bad = _run("--input", str(bad), "--schema", str(schema), "--format", "json", "--fail-on-findings")
    assert res_bad.returncode == 1
    assert json.loads(res_bad.stdout)["metadata"]["error_count"] >= 2
