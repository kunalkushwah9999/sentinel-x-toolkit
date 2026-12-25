from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/port_inventory_diff.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_diffs_ports_and_elevates_sensitive_admin_ports(tmp_path: Path) -> None:
    old = tmp_path / "old.csv"
    old.write_text("host,port,proto,service\napp.example.test,443,tcp,https\n", encoding="utf-8")
    new = tmp_path / "new.csv"
    new.write_text("host,port,proto,service\napp.example.test,443,tcp,https\napp.example.test,5432,tcp,postgres\napp.example.test,8443,tcp,alt-https\n", encoding="utf-8")
    res = _run("--baseline", str(old), "--current", str(new), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["target"]: f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert rules["app.example.test:5432/tcp"] == "PORT-DIFF-SENSITIVE-EXPOSED"
    assert rules["app.example.test:8443/tcp"] == "PORT-DIFF-NEW-EXPOSURE"
