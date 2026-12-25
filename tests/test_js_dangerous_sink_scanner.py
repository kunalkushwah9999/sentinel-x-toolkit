"""Tests for scripts/06_js_frontend/js_dangerous_sink_scanner.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("js_dangerous_sink_scanner", ROOT / "scripts/06_js_frontend/js_dangerous_sink_scanner.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_js_sink_scanner_detects_and_respects_ignore(tmp_path: Path) -> None:
    js = tmp_path / "ui.js"
    js.write_text(
        "\n".join(
            [
                "// el.innerHTML = comment;",
                "el.innerHTML = userInput;",
                "const fn = new Function('return 1');",
                "eval(expr);",
                "document.write(msg); // sentinelx: ignore-sink",
                "safeEl.innerHTML = DOMPurify.sanitize(html);",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "sinks.json"
    rc = MOD.main(["--input", str(js), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    rules = [f["rule_id"] for f in findings]
    assert "JS-SINK-INNERHTML" in rules
    assert "JS-SINK-FUNCTION" in rules
    assert "JS-SINK-EVAL" in rules
    assert "JS-SINK-DOC-WRITE" not in rules
    assert findings[-1]["severity"] == "low"
