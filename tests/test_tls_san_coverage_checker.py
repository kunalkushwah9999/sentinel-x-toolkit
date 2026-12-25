from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/tls_san_coverage_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_enforces_rfc6125_single_label_wildcard_san(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("api.example.test\nexample.test\na.b.example.test\n", encoding="utf-8")
    sans = tmp_path / "sans.json"
    sans.write_text(json.dumps({"sans": ["*.example.test"]}), encoding="utf-8")
    res = _run("--hosts", str(hosts), "--cert", str(sans), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    uncovered = {f["target"] for f in json.loads(res.stdout)["findings"]}
    assert uncovered == {"example.test", "a.b.example.test"}
