from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/yaml_lint_safe.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_duplicate_keys_and_unsafe_python_tags(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("auth: true\nauth: false\npayload: !!python/object/apply:os.system ['echo hi']\n", encoding="utf-8")
    res = _run("--input", str(bad), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"YAML-UNSAFE-TAG", "YAML-DUPLICATE-KEY", "YAML-PARSE-ERROR"} <= rules
