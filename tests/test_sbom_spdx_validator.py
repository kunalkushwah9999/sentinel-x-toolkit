from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/sbom_spdx_validator.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_validates_spdx_and_flags_duplicates_and_gaps(tmp_path: Path) -> None:
    bad = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "MIT",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo",
        "creationInfo": {},
        "packages": [
            {"SPDXID": "SPDXRef-A", "name": "pkg-a"},
            {"SPDXID": "SPDXRef-A", "name": "pkg-b"},
        ],
    }
    p = tmp_path / "sbom.spdx.json"
    p.write_text(json.dumps(bad), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "SPDX-MISSING-FIELD",
        "SPDX-DATA-LICENSE",
        "SPDX-INCOMPLETE-CREATIONINFO",
        "SPDX-DUPLICATE-ID",
        "SPDX-PKG-MISSING-VERSION",
        "SPDX-PKG-MISSING-LICENSE",
        "SPDX-PKG-MISSING-CHECKSUM",
        "SPDX-MISSING-DESCRIBES",
    } <= rules
