from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/tls_protocol_version_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_offline_flags_legacy_protocols_and_active_requires_scope(tmp_path: Path) -> None:
    inp = tmp_path / "tls.json"
    inp.write_text(json.dumps([{"host": "app.example.test", "port": 443, "protocols": ["TLSv1.0", "TLSv1.2"]}]), encoding="utf-8")
    res = _run("--input", str(inp), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"TLS-DEPRECATED-PROTOCOL", "TLS-NO-TLS13"} <= rules

    # Active mode without --scope must exit 3 (scope violation)
    assert _run("--host", "app.example.test").returncode == 3
