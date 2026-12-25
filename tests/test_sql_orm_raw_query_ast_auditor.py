from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "sql_orm_raw_query_ast_auditor.py"


def test_detects_orm_raw_sql_escape_hatches(tmp_path: Path) -> None:
    (tmp_path / "repo.py").write_text(
        "\n".join(
            [
                'User.objects.raw(f"SELECT * FROM users WHERE name={name}")',
                'session.execute(text(f"SELECT * FROM orders WHERE id={oid}"))',
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "repo.ts").write_text(
        "\n".join(
            [
                "prisma.$queryRawUnsafe('SELECT 1');",
                "sequelize.query(`SELECT * FROM users WHERE id=${id}`);",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "repo.rb").write_text('User.find_by_sql("SELECT * FROM users WHERE name=#{name}")\n', encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "SQL-ORM-DJANGO-RAW-DYNAMIC",
        "SQL-ORM-SQLALCHEMY-TEXT-DYNAMIC",
        "SQL-ORM-PRISMA-UNSAFE",
        "SQL-ORM-JS-RAW-INTERPOLATION",
        "SQL-ORM-RAILS-INTERPOLATION",
    }.issubset(ids)
