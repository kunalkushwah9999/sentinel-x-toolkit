"""Tests for scripts/11_utilities/csv_formula_injection_checker.py."""

from __future__ import annotations

import csv
import importlib.util
import io
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("csv_formula_injection_checker", ROOT / "scripts/11_utilities/csv_formula_injection_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_csv_formula_detection_skips_numbers_and_sanitizes(tmp_path: Path) -> None:
    inp = tmp_path / "data.csv"
    inp.write_text('name,balance,formula,tag\nalice,-42.5,"=SUM(1,2)",@cmd\nbob,+3.14,ok,safe\n', encoding="utf-8")
    out_json = tmp_path / "report.json"
    out_csv = tmp_path / "clean.csv"
    rc = MOD.main(
        ["--input", str(inp), "--sanitize-output", str(out_csv), "--format", "json", "--output", str(out_json), "--fail-on-findings"]
    )
    assert rc == 1
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["metadata"]["flagged_cells"] == 2
    rows = list(csv.reader(io.StringIO(out_csv.read_text(encoding="utf-8"))))
    assert rows[1][1] == "-42.5"  # numeric negative preserved
    assert rows[1][2] == "'=SUM(1,2)"
    assert rows[1][3] == "'@cmd"
    assert rows[2][1] == "+3.14"
