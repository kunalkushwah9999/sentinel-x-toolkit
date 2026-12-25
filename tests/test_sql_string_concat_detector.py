"""Tests for scripts/08_source_deps_secrets/sql_string_concat_detector.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sql_string_concat_detector", ROOT / "scripts/08_source_deps_secrets/sql_string_concat_detector.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sql_detector_catches_dynamic_and_skips_parameterized(tmp_path: Path) -> None:
    src = tmp_path / "db.py"
    src.write_text(
        "\n".join(
            [
                "def handler(cur, uid):",
                "    cur.execute(f'SELECT * FROM users WHERE id = {uid}')",
                "    q = 'DELETE FROM sessions WHERE id = ' + str(uid)",
                "    cur.execute(q)",
                "    cur.execute('SELECT * FROM items WHERE name = %s' % uid)",
                "    cur.execute('UPDATE users SET a = {}'.format(uid))",
                "    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))",
                "    cur.execute('SELECT * FROM users WHERE id = %s', (uid,))",
                "    cur.execute(f'SELECT * FROM {tbl}')  # sentinelx: ignore-sql",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "sql.json"
    rc = MOD.main(["--input", str(src), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 4
    assert all(f["cwe"] == "CWE-89" for f in findings)
    assert any("variable `q`" in f["description"] for f in findings)
