from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "ruby_rails_security_auditor.py"


def test_detects_rails_security_findings(tmp_path: Path) -> None:
    (tmp_path / "ctrl.rb").write_text(
        "\n".join(
            [
                "skip_before_action :verify_authenticity_token",
                "YAML.load(body)",
                "Marshal.load(blob)",
                "eval(code)",
                "params[:klass].constantize",
                "URI.open(params[:url])",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "RAILS-CSRF-SKIP",
        "RAILS-YAML-LOAD",
        "RAILS-MARSHAL-LOAD",
        "RAILS-DYNAMIC-EVAL",
        "RAILS-CONSTANTIZE-SEND-PARAMS",
        "RAILS-OPEN-PARAMS",
    }.issubset(ids)
