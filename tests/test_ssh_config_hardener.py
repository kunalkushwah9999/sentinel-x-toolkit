"""Tests for scripts/03_network_tls/ssh_config_hardener.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ssh_config_hardener", ROOT / "scripts/03_network_tls/ssh_config_hardener.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sshd_audit_flags_insecure_directives(tmp_path: Path) -> None:
    cfg = tmp_path / "sshd_config"
    cfg.write_text(
        "\n".join(
            [
                "PermitRootLogin yes",
                "PasswordAuthentication yes",
                "PermitEmptyPasswords yes",
                "MaxAuthTries 8",
                "KexAlgorithms diffie-hellman-group1-sha1",
                "Ciphers aes128-cbc",
                "MACs hmac-md5",
                "Match User backup",
                "  PasswordAuthentication no",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "ssh.json"
    rc = MOD.main(["--input", str(cfg), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "SSH-ROOT-LOGIN" in rules
    assert "SSH-PASSWORD-AUTH" in rules
    assert "SSH-EMPTY-PASSWORDS" in rules
    assert "SSH-HIGH-MAX-AUTH-TRIES" in rules
    assert "SSH-WEAK-KEX" in rules
    assert "SSH-WEAK-CIPHER" in rules
    assert "SSH-WEAK-MAC" in rules
    assert "SSH-MANUAL-MATCH-REVIEW" in rules
