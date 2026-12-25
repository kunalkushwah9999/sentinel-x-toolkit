from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/openssl_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_weak_openssl_settings(tmp_path: Path) -> None:
    cnf = tmp_path / "openssl.cnf"
    cnf.write_text(
        "\n".join([
            "MinProtocol = TLSv1.0",
            "CipherString = DEFAULT@SECLEVEL=1:RC4",
            "Options = UnsafeLegacyRenegotiation",
            "ssl_protocols TLSv1 TLSv1.2;",
            "Curves = secp192r1",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(cnf), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "OSSL-MIN-PROTOCOL-WEAK",
        "OSSL-LOW-SECLEVEL",
        "OSSL-UNSAFE-RENEG",
        "OSSL-WEAK-CIPHER-TOKEN",
        "OSSL-LEGACY-PROTO-LIST",
        "OSSL-WEAK-CURVE",
    } <= rules
