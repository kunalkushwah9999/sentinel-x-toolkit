from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/dkim_selector_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_audits_real_rsa_1024_revoked_test_mode_and_sha1(tmp_path: Path) -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    spki_der = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    b64_key = base64.b64encode(spki_der).decode("ascii")

    recs = {
        "s1": f"v=DKIM1; k=rsa; h=sha1; t=y; p={b64_key}",
        "old": "v=DKIM1; p=",
    }
    p = tmp_path / "dkim.json"
    p.write_text(json.dumps(recs), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"DKIM-RSA-UNDER-2048", "DKIM-TEST-MODE", "DKIM-SHA1-HASH", "DKIM-REVOKED-SELECTOR"} <= rules
