from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/ssti_template_sink_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_dynamic_template_sinks_and_ignores_literals(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "render_template_string(user_tpl)\nrender_template_string('<h1>Static</h1>')\nenv = Environment(autoescape=False)\n",
        encoding="utf-8",
    )
    (tmp_path / "view.js").write_text("const html = ejs.render(tpl);\n", encoding="utf-8")
    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert not any("app.py:2" in f["target"] for f in findings)
    rules = {f["rule_id"] for f in findings}
    assert {"SSTI-PY-DYNAMIC-TEMPLATE", "SSTI-JINJA-AUTOESCAPE-OFF", "SSTI-JS-RENDER-DYNAMIC"} <= rules
