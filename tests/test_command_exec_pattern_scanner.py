"""Tests for scripts/08_source_deps_secrets/command_exec_pattern_scanner.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("command_exec_pattern_scanner", ROOT / "scripts/08_source_deps_secrets/command_exec_pattern_scanner.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_command_exec_python_aliases_and_js(tmp_path: Path) -> None:
    py = tmp_path / "cmd.py"
    py.write_text(
        "\n".join(
            [
                "from os import system as run_cmd",
                "import subprocess",
                "def f(arg):",
                "    run_cmd(f'ls {arg}')",
                "    subprocess.run(arg, shell=True)",
                "    subprocess.run(['ls', '-l'], shell=False)",
                "    subprocess.run('whoami', shell=True)",
            ]
        ),
        encoding="utf-8",
    )
    js = tmp_path / "cmd.js"
    js.write_text("exec(`ls ${userDir}`);\n", encoding="utf-8")
    out = tmp_path / "cmd.json"
    rc = MOD.main(["--input", str(tmp_path), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 4
    sevs = sorted(f["severity"] for f in findings)
    assert sevs == ["high", "high", "high", "low"]  # constant 'whoami' downgraded to low
