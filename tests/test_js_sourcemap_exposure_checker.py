"""Tests for scripts/06_js_frontend/js_sourcemap_exposure_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("js_sourcemap_exposure_checker", ROOT / "scripts/06_js_frontend/js_sourcemap_exposure_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sourcemap_exposure_checker(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text("console.log(1);\n//# sourceMappingURL=app.js.map\n", encoding="utf-8")
    (tmp_path / "inline.js").write_text("console.log(2);\n//# sourceMappingURL=data:application/json;base64,e30=\n", encoding="utf-8")
    (tmp_path / "app.js.map").write_text(json.dumps({"version": 3, "sources": ["src/secret.ts"], "sourcesContent": ["const a = 1;"]}), encoding="utf-8")
    out = tmp_path / "sm.json"
    assert MOD.main(["--input", str(tmp_path), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    raw = out.read_text(encoding="utf-8")
    assert "const a = 1;" not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "SOURCEMAP-URL-REFERENCE" in rules
    assert "SOURCEMAP-INLINE-EMBEDDED" in rules
    assert "SOURCEMAP-EXPOSED-CONTENT" in rules
