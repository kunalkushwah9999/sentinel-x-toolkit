from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/http_archive_asset_miner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_mines_hosts_redacts_secrets_and_checks_scope(tmp_path: Path) -> None:
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "url": "https://api.example.test/v1/profile?access_token=SUPERSECRET123",
                        "headers": [{"name": "Authorization", "value": "Bearer TOPSECRETJWT"}],
                        "cookies": [{"name": "sid", "value": "RAWCOOKIE999"}],
                    },
                    "response": {"content": {"mimeType": "application/json; charset=utf-8", "text": '{"secret":"BODYVAL"}'}},
                },
                {
                    "request": {"url": "http://legacy.other.test/assets/app.js"},
                    "response": {"content": {"mimeType": "application/javascript"}},
                },
                {
                    "request": {"url": "http://127.0.0.1:8080/health"},
                    "response": {"content": {"mimeType": "text/plain"}},
                },
            ]
        }
    }
    scope = {
        "approved_domains": ["*.example.test"],
        "approved_ips": [],
        "approved_ports": [443],
        "approved_protocols": ["https"],
        "permitted_categories": ["http_headers"],
    }
    har_path = tmp_path / "traffic.har"
    scope_path = tmp_path / "scope.json"
    har_path.write_text(json.dumps(har), encoding="utf-8")
    scope_path.write_text(json.dumps(scope), encoding="utf-8")

    res = _run("--input", str(har_path), "--scope", str(scope_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for secret in ("SUPERSECRET123", "TOPSECRETJWT", "RAWCOOKIE999", "BODYVAL"):
        assert secret not in res.stdout

    data = json.loads(res.stdout)
    assert data["metadata"]["unique_hosts"] == 3
    assert data["metadata"]["in_scope_hosts"] == 1
    assert data["metadata"]["out_of_scope_hosts"] == 2
    assert any(f["rule_id"] == "HAR-ASSET-PLAINTEXT-HTTP" and f["target"] == "legacy.other.test" for f in data["findings"])
    assert not any(f["target"] == "127.0.0.1" for f in data["findings"])


def test_invalid_har_and_missing_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.har"
    bad.write_text(json.dumps({"not_log": {}}), encoding="utf-8")
    assert _run("--input", str(bad)).returncode == 2
    assert _run("--input", str(tmp_path / "missing.har")).returncode == 2
