from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "markdown_rich_text_xss_auditor.py"


def test_detects_markdown_xss_settings(tmp_path: Path) -> None:
    (tmp_path / "md.js").write_text("new MarkdownIt({ html: true }); marked.setOptions({ sanitize: false });\n", encoding="utf-8")
    (tmp_path / "md.tsx").write_text("rehypePlugins={[rehypeRaw]}\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"MD-RAW-HTML-ENABLED", "MD-SANITIZE-ESCAPE-OFF", "MD-REHYPE-RAW-NO-SANITIZE"}.issubset(ids)
