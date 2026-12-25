from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/ldap_xpath_sink_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_dynamic_ldap_and_xpath_and_honors_escape_helpers(tmp_path: Path) -> None:
    py = tmp_path / "dir.py"
    py.write_text(
        "\n".join([
            "conn.search_s(base, scope, f'(uid={username})')",
            "doc.xpath('/users/user[name=\"' + name + '\"]')",
        ]),
        encoding="utf-8",
    )
    safe = tmp_path / "safe.py"
    safe.write_text(
        "clean = escape_filter_chars(username)\nconn.search_s(base, scope, f'(uid={clean})')\n",
        encoding="utf-8",
    )
    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert not any("safe.py" in f["target"] for f in findings)
    assert {f["rule_id"] for f in findings} == {"LDAP-DYNAMIC-FILTER", "XPATH-DYNAMIC-QUERY"}
