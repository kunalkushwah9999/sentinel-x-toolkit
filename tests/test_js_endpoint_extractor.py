"""Tests for scripts/06_js_frontend/js_endpoint_extractor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("js_endpoint_extractor", ROOT / "scripts/06_js_frontend/js_endpoint_extractor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_extracts_and_classifies_endpoints(tmp_path: Path) -> None:
    js = tmp_path / "app.js"
    js.write_text(
        """
        const a = "https://api.example.test/v1/users";
        const b = "http://legacy.example.net/api/info";
        const c = "/graphql";
        fetch("/admin/settings");
        const img = "https://cdn.example.test/logo.png";
        const ns = "http://www.w3.org/2000/svg";
        """,
        encoding="utf-8",
    )
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"approved_domains": ["api.example.test"]}), encoding="utf-8")
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(tmp_path), "--scope", str(scope), "--format", "json", "--output", str(out)])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    eps = {e["endpoint"]: e for e in data["metadata"]["endpoints"]}
    assert eps["https://api.example.test/v1/users"]["in_scope"] is True
    assert eps["http://legacy.example.net/api/info"]["in_scope"] is False
    assert eps["/graphql"]["kind"] == "graphql"
    assert eps["/admin/settings"]["kind"] == "privileged_route_hint"
    assert "https://cdn.example.test/logo.png" not in eps
    assert "http://www.w3.org/2000/svg" not in eps
