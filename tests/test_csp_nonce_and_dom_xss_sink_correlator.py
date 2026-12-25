from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "csp_nonce_and_dom_xss_sink_correlator.py"


def test_correlates_weak_csp_with_raw_html_sinks(tmp_path: Path) -> None:
    (tmp_path / "page.vue").write_text('<div v-html="msg"></div>\n', encoding="utf-8")
    (tmp_path / "tpl.html").write_text("{{ user_bio | safe }}\n", encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--input",
            str(tmp_path),
            "--csp",
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' data:",
            "--format",
            "json",
            "--fail-on-findings",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    ids = {f["rule_id"] for f in data["findings"]}
    assert "CSP-XSS-CORRELATED-RISK" in ids
    assert "CSP-DEFENSE-GAP" in ids
    assert data["metadata"]["sink_hits"] == 2
