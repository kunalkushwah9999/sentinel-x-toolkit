from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/alpn_h2_policy_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_h2c_spdy_and_excessive_streams(tmp_path: Path) -> None:
    cfg = tmp_path / "alpn.json"
    cfg.write_text(json.dumps({"alpn_protocols": ["h2c", "spdy/3.1", "http/1.1"], "max_concurrent_streams": 1000}), encoding="utf-8")
    res = _run("--input", str(cfg), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"ALPN-H2C-ENABLED", "ALPN-DEPRECATED-PROTO", "ALPN-NO-H2", "H2-HIGH-CONCURRENT-STREAMS"} <= rules
