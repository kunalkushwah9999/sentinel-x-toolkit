from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/lockfile_diff_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_added_install_script_downgrade_and_registry_change(tmp_path: Path) -> None:
    old = {
        "packages": {
            "": {},
            "node_modules/a": {"version": "2.1.0", "resolved": "https://registry.npmjs.org/a/-/a-2.1.0.tgz"},
        }
    }
    new = {
        "packages": {
            "": {},
            "node_modules/a": {"version": "1.9.0", "resolved": "https://evil-mirror.test/a/-/a-1.9.0.tgz"},
            "node_modules/b": {"version": "0.1.0", "resolved": "http://insecure.test/b.tgz", "hasInstallScript": True},
        }
    }
    op, np_ = tmp_path / "old.json", tmp_path / "new.json"
    op.write_text(json.dumps(old), encoding="utf-8")
    np_.write_text(json.dumps(new), encoding="utf-8")

    res = _run("--baseline", str(op), "--current", str(np_), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"LOCKDIFF-ADDED-INSTALL-SCRIPT", "LOCKDIFF-HTTP-SOURCE", "LOCKDIFF-DOWNGRADE", "LOCKDIFF-REGISTRY-CHANGED"} <= rules
