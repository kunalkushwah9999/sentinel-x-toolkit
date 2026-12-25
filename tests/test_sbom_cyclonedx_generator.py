"""Tests for scripts/08_source_deps_secrets/sbom_cyclonedx_generator.py."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sbom_cyclonedx_generator", ROOT / "scripts/08_source_deps_secrets/sbom_cyclonedx_generator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cyclonedx_from_requirements_and_npm_lock(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.32.3 --hash=sha256:abcdef0123456789\nPyYAML>=6.0\n", encoding="utf-8")
    out_py = tmp_path / "py.cdx.json"
    assert MOD.main(["--input", str(req), "--name", "demo-py", "--app-version", "1.2.3", "--output", str(out_py)]) == 0
    sbom = json.loads(out_py.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    comps = {c["name"]: c for c in sbom["components"]}
    assert comps["requests"]["purl"] == "pkg:pypi/requests@2.32.3"
    assert comps["requests"]["hashes"][0]["alg"] == "SHA-256"

    sri_b64 = base64.b64encode(b"\x01\x02\x03\x04").decode("ascii")
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo-js"},
                    "node_modules/@scope/pkg": {"version": "2.0.0", "integrity": f"sha256-{sri_b64}"},
                },
            }
        ),
        encoding="utf-8",
    )
    out_js = tmp_path / "js.cdx.json"
    assert MOD.main(["--input", str(lock), "--output", str(out_js)]) == 0
    js_comp = json.loads(out_js.read_text(encoding="utf-8"))["components"][0]
    assert js_comp["purl"] == "pkg:npm/%40scope/pkg@2.0.0"
    assert js_comp["hashes"][0]["content"] == "01020304"
