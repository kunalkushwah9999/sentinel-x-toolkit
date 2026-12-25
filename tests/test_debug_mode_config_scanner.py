from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/debug_mode_config_scanner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_debug_flags_and_downgrades_dev_files(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text("DEBUG = True\nALLOWED_HOSTS = ['*']\n", encoding="utf-8")
    (tmp_path / "application.properties").write_text("management.endpoints.web.exposure.include=*\n", encoding="utf-8")
    (tmp_path / "settings_dev.py").write_text("DEBUG = True\n", encoding="utf-8")

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    rules = {f["rule_id"] for f in findings}
    assert {"DBG-PY-DEBUG-TRUE", "DBG-DJANGO-ALLOWED-HOSTS-WILDCARD", "DBG-SPRING-ACTUATOR-ALL"} <= rules
    dev_f = [f for f in findings if "settings_dev.py" in f["target"]][0]
    assert dev_f["severity"] == "low"
