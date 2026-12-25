from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "cors_origin_regex_bypass_auditor.py"


def test_detects_all_cors_origin_bypass_patterns(tmp_path: Path) -> None:
    src = tmp_path / "cors.js"
    src.write_text(
        "\n".join(
            [
                "if (origin.includes('example.com')) ok();",
                "if (origin.startsWith('https://example.com')) ok();",
                "if (origin.endsWith('example.com')) ok();",
                "if (origin.endsWith('.example.com')) ok_safe();",
                "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);",
                "if (origin === 'null') ok();",
            ]
        ),
        encoding="utf-8",
    )
    py_cfg = tmp_path / "settings.py"
    py_cfg.write_text("CORS_ALLOW_ALL_ORIGINS = True\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = {f["rule_id"] for f in findings}
    assert {
        "CORS-BYPASS-SUBSTRING",
        "CORS-BYPASS-PREFIX",
        "CORS-BYPASS-SUFFIX-NO-DOT",
        "CORS-BLIND-REFLECTION",
        "CORS-ALLOW-NULL",
        "CORS-ALLOW-ALL-CREDS",
    }.issubset(ids)
    # Leading-dot endsWith('.example.com') must NOT trigger CORS-BYPASS-SUFFIX-NO-DOT
    suffix_lines = [f["target"] for f in findings if f["rule_id"] == "CORS-BYPASS-SUFFIX-NO-DOT"]
    assert suffix_lines == ["cors.js:3"]
