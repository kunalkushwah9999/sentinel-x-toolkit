from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "regex_auth_bypass_and_redos_auditor.py"


def test_detects_unanchored_url_unescaped_dot_and_redos(tmp_path: Path) -> None:
    f = tmp_path / "re_checks.py"
    f.write_text(
        "\n".join(
            [
                "rx1 = re.compile(r'https://api.example.com')",
                "rx2 = re.compile(r'(a+)+$')",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"REGEX-UNANCHORED-URL-ALLOWLIST", "REGEX-UNESCAPED-DOMAIN-DOT", "REGEX-NESTED-QUANTIFIER-REDOS"}.issubset(ids)
