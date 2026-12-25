from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "jwt_jwk_confusion_config_auditor.py"


def test_detects_jwt_algorithm_confusion_and_jku_risks(tmp_path: Path) -> None:
    (tmp_path / "jwt_cfg.py").write_text(
        "\n".join(
            [
                "jwt.decode(tok, key, algorithms=['RS256', 'HS256'])",
                "jwt.decode(tok, public_key, algorithms=['HS256'])",
                "requests.get(header['jku'])",
                "JWK.from_json(header['jwk'])",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "JWT-MIXED-ASYM-SYM-ALGS",
        "JWT-PUBKEY-WITH-HS-ALG",
        "JWT-UNTRUSTED-JKU-FETCH",
        "JWT-EMBEDDED-HEADER-JWK",
    }.issubset(ids)
