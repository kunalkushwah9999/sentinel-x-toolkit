from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "password_hash_timing_and_truncation_auditor.py"


def test_detects_plaintext_weak_hash_logging_and_low_cost(tmp_path: Path) -> None:
    (tmp_path / "pw.py").write_text(
        "\n".join(
            [
                "if user.password == supplied:",
                "    pass",
                "h = hashlib.md5(password.encode())",
                "logger.info('login password=%s', password)",
                "s = bcrypt.gensalt(rounds=6)",
                "k = hashlib.pbkdf2_hmac('sha256', b'a', b'b', 50000)",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "PW-PLAINTEXT-COMPARE",
        "PW-FAST-UNSALTED-HASH",
        "PW-LOGGED-CREDENTIAL",
        "PW-BCRYPT-LOW-COST",
        "PW-PBKDF2-LOW-ITERS",
    }.issubset(ids)
