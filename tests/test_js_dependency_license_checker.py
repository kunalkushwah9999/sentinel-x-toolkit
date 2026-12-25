from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_dependency_license_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_copyleft_deprecated_http_git_and_install_scripts(tmp_path: Path) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/bad-pkg": {
                "version": "1.0.0",
                "license": "GPL-3.0-only",
                "deprecated": "Use good-pkg instead",
                "resolved": "http://registry.example.test/bad-pkg.tgz",
                "hasInstallScript": True,
            },
            "node_modules/git-pkg": {
                "version": "0.1.0",
                "license": "MIT",
                "resolved": "git+https://github.com/org/repo.git",
            },
            "node_modules/clean-pkg": {"version": "2.0.0", "license": "MIT", "resolved": "https://registry.npmjs.org/clean-pkg/-/clean-pkg-2.0.0.tgz"},
        },
    }
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps(lock), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "NPM-LOCK-DENIED-LICENSE",
        "NPM-LOCK-DEPRECATED",
        "NPM-LOCK-HTTP-RESOLVED",
        "NPM-LOCK-UNPINNED-GIT",
        "NPM-LOCK-INSTALL-SCRIPTS",
    } <= rules
