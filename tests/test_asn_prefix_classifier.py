from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/asn_prefix_classifier.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_longest_prefix_match_and_third_party_flag(tmp_path: Path) -> None:
    asn_csv = tmp_path / "asn.csv"
    asn_csv.write_text("prefix,asn,org\n203.0.113.0/24,AS64500,FirstParty\n203.0.113.128/25,AS64512,ThirdPartyCDN\n", encoding="utf-8")
    ips = tmp_path / "ips.txt"
    ips.write_text("203.0.113.10\n203.0.113.200\n8.8.8.8\n10.0.0.1\n", encoding="utf-8")

    res = _run("--ips", str(ips), "--asn-map", str(asn_csv), "--expected-asn", "AS64500", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    results = {r["ip"]: r for r in data["metadata"]["results"]}
    assert results["203.0.113.10"]["asn"] == "AS64500"
    assert results["203.0.113.200"]["asn"] == "AS64512"
    assert results["8.8.8.8"]["classification"] == "unmapped"
    assert results["10.0.0.1"]["classification"] == "non_routable"
    rules = {f["rule_id"] for f in data["findings"]}
    assert {"ASN-THIRD-PARTY-IP", "ASN-UNMAPPED-IP"} <= rules
