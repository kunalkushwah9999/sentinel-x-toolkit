from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/reverse_dns_csv_mapper.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_missing_mismatch_external_stale_and_duplicate_ptr(tmp_path: Path) -> None:
    csv_f = tmp_path / "ptr.csv"
    csv_f.write_text(
        "ip,ptr,forward_host\n"
        "203.0.113.1,,\n"
        "203.0.113.2,old-staging.other.test,prod.example.test\n"
        "203.0.113.3,old-staging.other.test,\n",
        encoding="utf-8",
    )
    res = _run("--input", str(csv_f), "--expected-domain", "example.test", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"RDNS-MISSING-PTR", "RDNS-FWD-REV-MISMATCH", "RDNS-UNEXPECTED-DOMAIN", "RDNS-STALE-NAME-HINT", "RDNS-DUPLICATE-PTR"} <= rules
