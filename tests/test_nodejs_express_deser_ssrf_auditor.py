from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "nodejs_express_deser_ssrf_auditor.py"


def test_detects_node_express_high_impact_sinks(tmp_path: Path) -> None:
    (tmp_path / "srv.js").write_text(
        "\n".join(
            [
                "eval(code);",
                "serialize.unserialize(payload);",
                "exec(`ls ${req.query.dir}`);",
                "await axios.get(req.query.url);",
                "res.send(req.query.msg);",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "NODE-CODE-EVAL",
        "NODE-UNSAFE-DESER",
        "NODE-CHILD-PROCESS-EXEC",
        "NODE-OUTBOUND-REQ-SSRF",
        "NODE-RES-SEND-REFLECTED",
    }.issubset(ids)
