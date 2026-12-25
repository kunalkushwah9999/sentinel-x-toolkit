from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/regex_redos_heuristic_linter.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_nested_quantifier_dotstar_overlap_and_bad_syntax(tmp_path: Path) -> None:
    p = tmp_path / "pats.txt"
    p.write_text("(a+)+\n^a.*b.*c$\n(foo|foobar)+\n[unclosed\n^[a-z0-9-]+$\n", encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"REDOS-NESTED-QUANTIFIER", "REDOS-MULTIPLE-DOTSTAR", "REDOS-OVERLAPPING-ALT", "REDOS-INVALID-SYNTAX"} <= rules
