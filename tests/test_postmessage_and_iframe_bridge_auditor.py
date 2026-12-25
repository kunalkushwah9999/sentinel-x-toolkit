from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "postmessage_and_iframe_bridge_auditor.py"


def test_detects_postmessage_origin_wildcard_and_sink(tmp_path: Path) -> None:
    (tmp_path / "bridge.js").write_text(
        "\n".join(
            [
                "window.addEventListener('message', (event) => {",
                "  el.innerHTML = event.data;",
                "});",
                "parent.postMessage(payload, '*');",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "weak.js").write_text("if (event.origin.includes('example.com')) ok();\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "PM-NO-ORIGIN-CHECK",
        "PM-DATA-TO-DANGEROUS-SINK",
        "PM-WEAK-ORIGIN-CHECK",
        "PM-WILDCARD-TARGET-ORIGIN",
    }.issubset(ids)
