from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_prototype_pollution_pattern_scan.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_pollution_patterns_and_respects_guards(tmp_path: Path) -> None:
    bad = tmp_path / "merge.js"
    bad.write_text(
        "\n".join([
            "function deepMerge(target, src) {",
            "  for (const key in src) {",
            "    target[key] = src[key];",
            "  }",
            "}",
            "obj.__proto__.polluted = true;",
            "Object.setPrototypeOf(a, b);",
            "const cfg = Object.assign({}, JSON.parse(raw));",
            "_.defaultsDeep(base, userInput);",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(bad), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "JSPP-DYNAMIC-KEY-WRITE",
        "JSPP-PROTO-ACCESS",
        "JSPP-SET-PROTOTYPE-OF",
        "JSPP-ASSIGN-JSON-PARSE",
        "JSPP-UNSAFE-MERGE-HELPER",
    } <= rules

    good = tmp_path / "safe.js"
    good.write_text(
        "\n".join([
            "function safeMerge(target, src) {",
            "  for (const key of Object.keys(src)) {",
            "    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;",
            "    target[key] = src[key];",
            "  }",
            "}",
        ]),
        encoding="utf-8",
    )
    res_good = _run("--input", str(good), "--format", "json", "--fail-on-findings")
    assert res_good.returncode == 0
    assert json.loads(res_good.stdout)["findings"] == []
