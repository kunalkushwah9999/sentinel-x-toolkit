"""Tests for scripts/08_source_deps_secrets/unsafe_deserialization_scanner.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("unsafe_deserialization_scanner", ROOT / "scripts/08_source_deps_secrets/unsafe_deserialization_scanner.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_unsafe_deser_python_and_js(tmp_path: Path) -> None:
    py = tmp_path / "loader.py"
    py.write_text(
        "\n".join(
            [
                "import pickle, shelve, jsonpickle, yaml, torch",
                "pickle.loads(b'')",
                "shelve.open('db')",
                "jsonpickle.decode('{}')",
                "yaml.unsafe_load('a: 1')",
                "yaml.load('a: 1', Loader=yaml.SafeLoader)",
                "torch.load('model.pt')",
                "torch.load('model.pt', weights_only=True)",
                "pickle.load(fh)  # sentinelx: ignore-deser",
            ]
        ),
        encoding="utf-8",
    )
    js = tmp_path / "ser.js"
    js.write_text("const s = require('node-serialize');\n", encoding="utf-8")
    out = tmp_path / "deser.json"
    rc = MOD.main(["--input", str(tmp_path), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = [f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert rules.count("DESER-PY-BINARY") == 1
    assert rules.count("DESER-PY-SHELVE") == 1
    assert rules.count("DESER-PY-JSONPICKLE") == 1
    assert rules.count("DESER-YAML-UNSAFE") == 1
    assert rules.count("DESER-TORCH-WEIGHTS-ONLY") == 1
    assert rules.count("DESER-JS-UNSERIALIZE") == 1
