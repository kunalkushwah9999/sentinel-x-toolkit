from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/synthetic_data_fixture_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_non_synthetic_secrets_pii_and_redacts_output(tmp_path: Path) -> None:
    fx = tmp_path / "sample.json"
    fake_aws = "AKIA1234567890ABCDEF"
    fake_card = "4532 0151 1283 0366"
    fx.write_text(
        json.dumps({"email": "real.person@gmail.com", "key": fake_aws, "ssn": "123-45-6789", "card": fake_card}),
        encoding="utf-8",
    )
    res = _run("--input", str(fx), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for secret in ("real.person@gmail.com", fake_aws, "123-45-6789", fake_card):
        assert secret not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"FIXTURE-AWS-KEY", "FIXTURE-SSN", "FIXTURE-REAL-EMAIL-DOMAIN", "FIXTURE-LUHN-CARD"} <= rules

    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({"email": "alice@example.test", "note": "synthetic placeholder"}), encoding="utf-8")
    assert _run("--input", str(clean), "--format", "json", "--fail-on-findings").returncode == 0
