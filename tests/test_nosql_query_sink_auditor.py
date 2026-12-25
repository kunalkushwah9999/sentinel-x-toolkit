from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/nosql_query_sink_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_where_raw_body_regex_and_sanitize_filter_off(tmp_path: Path) -> None:
    js = tmp_path / "repo.js"
    js.write_text(
        "\n".join([
            "db.users.find({ $where: expr });",
            "User.findOne(req.body);",
            "db.items.find({ name: { $regex: req.query.q } });",
            "mongoose.set('sanitizeFilter', false);",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(js), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"NOSQL-MONGO-WHERE", "NOSQL-RAW-REQ-QUERY", "NOSQL-DYNAMIC-REGEX"} <= rules
