from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/api_key_lifecycle_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_raw_secret_col_stale_unrotated_expired_and_redacts(tmp_path: Path) -> None:
    csv_file = tmp_path / "keys.csv"
    csv_file.write_text(
        "id,owner,api_key,created_at,last_used_at,expires_at,scopes,status\n"
        "k1,,LIVEKEYVALUE999,2020-01-01T00:00:00Z,2020-02-01T00:00:00Z,2021-01-01T00:00:00Z,*,active\n",
        encoding="utf-8",
    )
    res = _run("--input", str(csv_file), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "LIVEKEYVALUE999" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "APIKEY-INVENTORY-CONTAINS-RAW-SECRET",
        "APIKEY-EXPIRED-STILL-ACTIVE",
        "APIKEY-UNROTATED",
        "APIKEY-STALE-UNUSED",
        "APIKEY-OVERBROAD-SCOPES",
        "APIKEY-MISSING-OWNER",
    } <= rules
