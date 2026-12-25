"""Tests for scripts/03_network_tls/ssh_key_metadata_auditor.py."""

from __future__ import annotations

import base64
import importlib.util
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ssh_key_metadata_auditor", ROOT / "scripts/03_network_tls/ssh_key_metadata_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _ssh_str(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _build_rsa_pub(bits: int) -> str:
    n = (1 << (bits - 1)) | 1
    n_bytes = n.to_bytes((bits + 7) // 8, "big")
    if n_bytes[0] & 0x80:
        n_bytes = b"\x00" + n_bytes
    wire = _ssh_str(b"ssh-rsa") + _ssh_str(b"\x01\x00\x01") + _ssh_str(n_bytes)
    return base64.b64encode(wire).decode("ascii")


def test_ssh_key_auditor_detects_weak_rsa_ed25519_and_private_key(tmp_path: Path) -> None:
    rsa1024 = _build_rsa_pub(1024)
    ed_wire = _ssh_str(b"ssh-ed25519") + _ssh_str(b"\x01" * 32)
    ed_b64 = base64.b64encode(ed_wire).decode("ascii")
    ak = tmp_path / "authorized_keys"
    ak.write_text(
        "\n".join(
            [
                f'command="/bin/echo hi" ssh-rsa {rsa1024} old-key',
                f"ssh-ed25519 {ed_b64} modern-key",
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "SuperSecretPrivateKeyBodyDoNotEmit",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "sshk.json"
    rc = MOD.main(["--input", str(ak), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert "SuperSecretPrivateKeyBodyDoNotEmit" not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "SSHKEY-PRIVATE-KEY-FOUND" in rules
    assert "SSHKEY-WEAK-RSA" in rules
    assert "SSHKEY-FORCED-CMD-UNRESTRICTED" in rules
