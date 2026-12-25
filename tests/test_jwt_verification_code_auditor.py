from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "jwt_verification_code_auditor.py"


def test_detects_jwt_weaknesses_and_redacts_secret(tmp_path: Path) -> None:
    secret_val = "HardcodedJwtKey98765"
    py = tmp_path / "auth.py"
    py.write_text(
        "\n".join(
            [
                f"JWT_SECRET = '{secret_val}'",
                "jwt.decode(tok, options={'verify_signature': False, 'verify_exp': False, 'verify_aud': False})",
                "jwt.decode(tok, key, algorithms=['none', 'HS256'])",
                "hdr = jwt.get_unverified_header(tok)",
            ]
        ),
        encoding="utf-8",
    )
    js = tmp_path / "auth.js"
    js.write_text(
        "\n".join(
            [
                "const p = jwt.decode(token);",
                "jwt.verify(token, k, { ignoreExpiration: true });",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_val not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "JWT-CODE-HARDCODED-SECRET",
        "JWT-CODE-VERIFY-SIG-FALSE",
        "JWT-CODE-IGNORE-EXP",
        "JWT-CODE-SKIP-AUD-ISS",
        "JWT-CODE-ALG-NONE",
        "JWT-CODE-UNTRUSTED-HEADER-KEY",
        "JWT-CODE-UNVERIFIED-DECODE-JS",
    }.issubset(ids)
