from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/ssrf_fetch_sink_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_unvalidated_fetch_and_honors_allowlist_guard(tmp_path: Path) -> None:
    py = tmp_path / "fetcher.py"
    py.write_text(
        "\n".join([
            "import requests",
            "def unsafe_fetch(url):",
            "    return requests.get(url)",
            "def safe_fetch(url):",
            "    if host not in ALLOWED_HOSTS: raise ValueError()",
            "    return requests.get(url, allow_redirects=False)",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(py), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SSRF-PY-UNVALIDATED-FETCH"
    assert findings[0]["target"].endswith(":3")
