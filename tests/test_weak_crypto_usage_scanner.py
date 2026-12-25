from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/weak_crypto_usage_scanner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_weak_crypto_and_respects_usedforsecurity_false(tmp_path: Path) -> None:
    (tmp_path / "crypto.py").write_text(
        "\n".join([
            "import hashlib",
            "h1 = hashlib.md5(b'a')",
            "h2 = hashlib.md5(b'cache', usedforsecurity=False)",
            "c = AES.new(key, AES.MODE_ECB)",
            "d = DES.new(key, DES.MODE_CBC)",
        ]),
        encoding="utf-8",
    )
    (tmp_path / "crypto.js").write_text(
        "const token = Math.random().toString(36);\nconst h = crypto.createHash('sha1');\n",
        encoding="utf-8",
    )
    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert not any("crypto.py:3" in f["target"] for f in findings)
    rules = {f["rule_id"] for f in findings}
    assert {"CRYPTO-PY-MD5", "CRYPTO-PY-ECB-MODE", "CRYPTO-PY-WEAK-CIPHER", "CRYPTO-INSECURE-PRNG", "CRYPTO-SHA1-USAGE"} <= rules
