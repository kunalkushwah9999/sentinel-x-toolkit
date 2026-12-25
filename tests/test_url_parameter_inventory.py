from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/url_parameter_inventory.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_classifies_params_and_strips_values(tmp_path: Path) -> None:
    urls = tmp_path / "urls.txt"
    urls.write_text(
        "\n".join([
            "# comment line",
            "https://app.example.test/login?next=/home&api_key=MYSECRETKEY99",
            "https://app.example.test/fetch?callback_url=https://evil.example&order_id=42",
            "https://app.example.test/docs?template=invoice.html",
            "https://app.example.test/static",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(urls), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "MYSECRETKEY99" not in res.stdout
    assert "evil.example" not in res.stdout

    data = json.loads(res.stdout)
    assert data["metadata"]["urls_with_query"] == 3
    params = {p["name"]: p["categories"] for p in data["metadata"]["parameters"]}
    assert "auth_token_hint" in params["api_key"]
    assert "redirect_url" in params["next"]
    assert "ssrf_url_hint" in params["callback_url"]
    assert "object_id" in params["order_id"]
    assert "file_path_hint" in params["template"]
    rules = {f["rule_id"] for f in data["findings"]}
    assert {"PARAM-SENSITIVE-IN-QUERY", "PARAM-REDIRECT-REVIEW", "PARAM-URL-FETCH-REVIEW"} <= rules


def test_missing_file_returns_2(tmp_path: Path) -> None:
    assert _run("--input", str(tmp_path / "nope.txt")).returncode == 2
