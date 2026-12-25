"""Tests for scripts/06_js_frontend/js_postmessage_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("js_postmessage_auditor", ROOT / "scripts/06_js_frontend/js_postmessage_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_postmessage_flags_wildcard_missing_and_weak_origin(tmp_path: Path) -> None:
    js = tmp_path / "msg.js"
    js.write_text(
        "\n".join(
            [
                "window.parent.postMessage({ok: true}, '*');",
                "window.addEventListener('message', (e) => {",
                "  doWork(e.data);",
                "});",
                "window.onmessage = (ev) => {",
                "  if (ev.origin.includes('example.test')) handle(ev.data);",
                "};",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "pm.json"
    rc = MOD.main(["--input", str(js), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "JS-POSTMSG-WILDCARD-TARGET" in rules
    assert "JS-POSTMSG-NO-ORIGIN-CHECK" in rules
    assert "JS-POSTMSG-WEAK-ORIGIN-CHECK" in rules
