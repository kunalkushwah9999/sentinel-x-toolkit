from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/hardcoded_url_ip_scanner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_http_private_ip_debug_url_and_strips_query_values(tmp_path: Path) -> None:
    src = tmp_path / "cfg.py"
    src.write_text(
        "\n".join([
            "API = 'http://api.corp.test/v1?secret=QUERY_VAL_9'",
            "DB = '10.12.34.56'",
            "DBG = 'https://app.corp.test/actuator/env'",
            "NS = 'http://www.w3.org/2000/svg'",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(src), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "QUERY_VAL_9" not in res.stdout
    findings = json.loads(res.stdout)["findings"]
    assert not any("w3.org" in f["evidence"].get("endpoint", "") for f in findings)
    rules = {f["rule_id"] for f in findings}
    assert {"HC-PLAINTEXT-HTTP", "HC-INTERNAL-IP", "HC-DEBUG-ENDPOINT"} <= rules
