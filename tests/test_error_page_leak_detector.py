"""Tests for scripts/02_http_web/error_page_leak_detector.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("error_page_leak_detector", ROOT / "scripts/02_http_web/error_page_leak_detector.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_error_leak_signatures(tmp_path: Path) -> None:
    err = tmp_path / "err.html"
    err.write_text(
        "Traceback (most recent call last):\n  File '/var/www/app/main.py', line 10\n"
        "You're seeing this error because you have <code>DEBUG = True</code>\n"
        "psycopg2.ProgrammingError: syntax error\n"
        "at com.acme.Service(Service.java:42)\n",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(err), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "ERR-PY-TRACEBACK" in rules
    assert "ERR-DJANGO-DEBUG" in rules
    assert "ERR-SQL-DETAIL" in rules
    assert "ERR-JAVA-STACKTRACE" in rules
    assert "ERR-INTERNAL-PATH" in rules
