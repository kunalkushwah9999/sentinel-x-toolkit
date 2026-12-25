"""Tests for scripts/08_source_deps_secrets/python_ast_security_linter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("python_ast_security_linter", ROOT / "scripts/08_source_deps_secrets/python_ast_security_linter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_python_ast_linter_flags_patterns_and_respects_safe_kwargs(tmp_path: Path) -> None:
    src = tmp_path / "sample.py"
    src.write_text(
        "\n".join(
            [
                "import hashlib, pickle, subprocess, yaml, requests",
                "eval('1+1')",
                "subprocess.run('echo ok', shell=True)",
                "pickle.loads(b'')",
                "yaml.load('a: 1')",
                "yaml.load('a: 1', Loader=yaml.SafeLoader)",
                "hashlib.md5(b'abc')",
                "hashlib.md5(b'abc', usedforsecurity=False)",
                "requests.get('https://example.test', verify=False)",
                "exec('x=1')  # sentinelx: ignore-ast",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "ast.json"
    rc = MOD.main(["--input", str(src), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    rules = [f["rule_id"] for f in findings]
    assert rules.count("PY-AST-EVAL-EXEC") == 1
    assert rules.count("PY-AST-SUBPROCESS-SHELL") == 1
    assert rules.count("PY-AST-UNSAFE-DESER") == 1
    assert rules.count("PY-AST-YAML-LOAD") == 1
    assert rules.count("PY-AST-WEAK-HASH") == 1
    assert rules.count("PY-AST-TLS-VERIFY-OFF") == 1
