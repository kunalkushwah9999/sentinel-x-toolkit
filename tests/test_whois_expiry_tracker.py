from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/whois_expiry_tracker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_rdap_expired_unlocked_unsigned_and_redacts_vcard(tmp_path: Path) -> None:
    rdap = [
        {
            "ldhName": "expired.example.test",
            "events": [{"eventAction": "expiration", "eventDate": "2020-01-01T00:00:00Z"}],
            "status": ["active"],
            "secureDNS": {"delegationSigned": False},
            "entities": [{"vcardArray": ["vcard", [["email", {}, "text", "PRIVATE_REGISTRANT@real.test"]]]}],
        }
    ]
    p = tmp_path / "rdap.json"
    p.write_text(json.dumps(rdap), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "PRIVATE_REGISTRANT@real.test" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"DOMAIN-EXPIRED", "DOMAIN-NO-TRANSFER-LOCK", "DOMAIN-NO-DNSSEC"} <= rules
