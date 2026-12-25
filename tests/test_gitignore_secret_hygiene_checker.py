from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/gitignore_secret_hygiene_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_missing_and_negated_gitignore_rules(tmp_path: Path) -> None:
    gi = tmp_path / ".gitignore"
    gi.write_text(".env*\n!.env.local\n*.pem\n", encoding="utf-8")
    res = _run("--input", str(gi), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    missing = {f["evidence"]["probe"] for f in json.loads(res.stdout)["findings"]}
    assert ".env" not in missing
    assert "secrets/app.pem" not in missing
    assert ".env.local" in missing
    assert "certs/server.key" in missing
    assert "mobile/release.keystore" in missing
