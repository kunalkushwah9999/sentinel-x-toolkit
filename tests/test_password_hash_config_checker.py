from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/password_hash_config_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_weak_hashers_low_params_and_redacts_salts(tmp_path: Path) -> None:
    sample = tmp_path / "auth_config.py"
    sample.write_text(
        "\n".join([
            "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']",
            "def hash_password(password):",
            "    return hashlib.md5(password.encode()).hexdigest()",
            "salt = 'STATIC_SECRET_SALT_VALUE'",
            "bcrypt_salt = bcrypt.gensalt(rounds=6)",
            "embedded = '$2b$05$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
            "argon = PasswordHasher(time_cost=1, memory_cost=4096, parallelism=1)",
            "dk = hashlib.pbkdf2_hmac('sha256', password.encode(), os.urandom(16), 10000)",
            "sc = hashlib.scrypt(password.encode(), salt=os.urandom(16), n=1024, r=8, p=1)",
            "# hashlib.sha1(password.encode()) comment ignored",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(sample), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "STATIC_SECRET_SALT_VALUE" not in res.stdout
    assert "aaaaaaaaaaaaaaaaaaaaa" not in res.stdout

    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "PWHASH-DJANGO-WEAK",
        "PWHASH-FAST-DIGEST",
        "PWHASH-STATIC-SALT",
        "PWHASH-BCRYPT-LOW-COST",
        "PWHASH-BCRYPT-EMBEDDED-LOW-COST",
        "PWHASH-ARGON2-LOW-TIME",
        "PWHASH-ARGON2-LOW-MEMORY",
        "PWHASH-PBKDF2-LOW-ITERATIONS",
        "PWHASH-SCRYPT-WEAK-PARAMS",
    } <= rules


def test_strong_argon2_and_node_bcrypt_and_missing_input(tmp_path: Path) -> None:
    strong = tmp_path / "strong.py"
    strong.write_text(
        "from argon2 import PasswordHasher\nph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)\n",
        encoding="utf-8",
    )
    res = _run("--input", str(strong), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0
    assert json.loads(res.stdout)["findings"] == []

    node = tmp_path / "hash.js"
    node.write_text("const h = bcrypt.hashSync(password, 8);\n", encoding="utf-8")
    res_node = _run("--input", str(node), "--format", "json")
    assert any(f["rule_id"] == "PWHASH-BCRYPT-LOW-COST" for f in json.loads(res_node.stdout)["findings"])
    assert _run("--input", str(tmp_path / "missing.py")).returncode == 2
