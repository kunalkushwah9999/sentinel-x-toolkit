from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "html_template_autoescape_auditor.py"


def test_detects_autoescape_bypasses_across_frameworks(tmp_path: Path) -> None:
    (tmp_path / "env.py").write_text("env = Environment(autoescape=False)\n", encoding="utf-8")
    (tmp_path / "view.html").write_text("{% autoescape off %}{{ x }}{% endautoescape %}\n", encoding="utf-8")
    (tmp_path / "handler.go").write_text('import "text/template"\nfunc h(w http.ResponseWriter) { _ = template.HTML(s) }\n', encoding="utf-8")
    (tmp_path / "view.erb").write_text("<%= user.bio.html_safe %>\n", encoding="utf-8")
    (tmp_path / "tpl.js").write_text("new Handlebars.SafeString(x)\n", encoding="utf-8")
    (tmp_path / "tpl.pug").write_text("p !{userInput}\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "TPL-JINJA-AUTOESCAPE-OFF",
        "TPL-DJANGO-AUTOESCAPE-OFF",
        "TPL-GO-WRONG-PKG",
        "TPL-GO-TEXT-TEMPLATE-HTML",
        "TPL-RAILS-HTML-SAFE",
        "TPL-HBS-SAFESTRING",
        "TPL-PUG-UNESCAPED",
    }.issubset(ids)
