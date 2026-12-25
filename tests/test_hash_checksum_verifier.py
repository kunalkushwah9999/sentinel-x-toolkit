from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/hash_checksum_verifier.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_generates_verifies_detects_tamper_and_blocks_traversal(tmp_path: Path) -> None:
    d = tmp_path / "arts"
    d.mkdir()
    f = d / "file.txt"
    f.write_text("hello", encoding="utf-8")

    gen = _run("--generate", str(d), "--format", "json")
    assert gen.returncode == 0
    sums = tmp_path / "SHA256SUMS"
    sums.write_text(json.loads(gen.stdout)["metadata"]["sha256sums_text"] + "\n", encoding="utf-8")
    assert _run("--verify", str(sums), "--base-dir", str(d), "--format", "json", "--fail-on-findings").returncode == 0

    f.write_text("tampered", encoding="utf-8")
    with sums.open("a", encoding="utf-8") as fh:
        fh.write("0" * 64 + "  ../../etc/passwd\n")
    ver = _run("--verify", str(sums), "--base-dir", str(d), "--format", "json", "--fail-on-findings")
    assert ver.returncode == 1
    rules = {x["rule_id"] for x in json.loads(ver.stdout)["findings"]}
    assert rules == {"CHECKSUM-MISMATCH", "CHECKSUM-PATH-TRAVERSAL"}
