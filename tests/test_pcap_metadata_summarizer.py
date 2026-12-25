from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/pcap_metadata_summarizer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_summarizes_packets_flags_cleartext_and_anonymizes_src_ip(tmp_path: Path) -> None:
    csv_f = tmp_path / "pkts.csv"
    csv_f.write_text(
        "src_ip,dst_ip,dst_port,proto,tls_sni,tls_version\n"
        "198.51.100.42,203.0.113.10,80,tcp,,\n"
        "198.51.100.42,203.0.113.10,443,tcp,api.example.test,TLSv1.0\n",
        encoding="utf-8",
    )
    res = _run("--input", str(csv_f), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "198.51.100.42" not in res.stdout
    data = json.loads(res.stdout)
    assert data["metadata"]["top_snis"]["api.example.test"] == 1
    assert {f["rule_id"] for f in data["findings"]} == {"PCAP-CLEARTEXT-PORT", "PCAP-LEGACY-TLS"}
