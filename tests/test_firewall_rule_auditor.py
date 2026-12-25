from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/firewall_rule_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_open_all_and_admin_ports(tmp_path: Path) -> None:
    rules = [
        {"name": "open-all", "direction": "ingress", "action": "allow", "source": "0.0.0.0/0", "ports": "*"},
        {"name": "ssh-open", "direction": "ingress", "action": "allow", "source": "::/0", "ports": "22", "description": "temp"},
        {"name": "vpn-ssh", "direction": "ingress", "action": "allow", "source": "10.0.0.0/8", "ports": "22", "description": "ok"},
    ]
    p = tmp_path / "fw.json"
    p.write_text(json.dumps(rules), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    found = json.loads(res.stdout)["findings"]
    assert not any(f["target"] == "vpn-ssh" for f in found)
    assert {"FW-INGRESS-ALL-PORTS-OPEN", "FW-ADMIN-PORT-OPEN", "FW-MISSING-DESCRIPTION"} <= {f["rule_id"] for f in found}
