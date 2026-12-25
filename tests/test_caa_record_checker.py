from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/caa_record_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_unexpected_ca_wildcard_http_iodef_and_bad_flags(tmp_path: Path) -> None:
    p = tmp_path / "caa.txt"
    p.write_text(
        '\n'.join([
            '0 issue "letsencrypt.org"',
            '0 issue "other-ca.example"',
            '0 issuewild "rogue-ca.example"',
            '0 iodef "http://alerts.example.test/caa"',
            '5 issue "letsencrypt.org"',
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(p), "--expected-ca", "letsencrypt.org", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"CAA-UNEXPECTED-CA", "CAA-UNEXPECTED-WILDCARD-CA", "CAA-INSECURE-IODEF", "CAA-INVALID-FLAGS"} <= rules
