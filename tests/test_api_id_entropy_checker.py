from __future__ import annotations

import json
import subprocess
import sys
import uuid
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/api_id_entropy_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_sequential_and_uuidv1_while_redacting_raw_ids(tmp_path: Path) -> None:
    p = tmp_path / "ids.txt"
    u1 = str(uuid.uuid1())
    p.write_text(f"1001\n1002\n1003\n{u1}\n65f1a2b3c4d5e6f708192a3b\n", encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert u1 not in res.stdout
    assert "65f1a2b3c4d5e6f708192a3b" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"API-ID-SEQUENTIAL-NUMERIC", "API-ID-UUID-V1", "API-ID-OBJECTID-TIMESTAMPED"} <= rules


def test_uuidv4_ids_pass_cleanly(tmp_path: Path) -> None:
    p = tmp_path / "v4.json"
    p.write_text(json.dumps([str(uuid.uuid4()) for _ in range(5)]), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0
    assert json.loads(res.stdout)["metadata"]["dominant_class"] == "uuid_v4"
