from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "cookie_prefix_compliance_checker.py"


def test_validates_host_secure_prefixes_and_discards_values(tmp_path: Path) -> None:
    secret_v = "RAW_COOKIE_SECRET_ZZZ"
    p = tmp_path / "cookies.txt"
    p.write_text(
        "\n".join(
            [
                f"Set-Cookie: __Host-sid={secret_v}; Path=/app; Domain=.example.test",
                "Set-Cookie: __Secure-tok=abc; HttpOnly",
                "Set-Cookie: sessionid=xyz; Secure; HttpOnly",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_v not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "COOKIE-HOST-NO-SECURE",
        "COOKIE-HOST-BAD-PATH",
        "COOKIE-HOST-HAS-DOMAIN",
        "COOKIE-SECURE-NO-SECURE",
        "COOKIE-SESSION-NO-PREFIX",
    }.issubset(ids)
