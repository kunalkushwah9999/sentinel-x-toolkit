from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_third_party_inventory.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_inventories_third_party_and_flags_http_sri_floating(tmp_path: Path) -> None:
    html = (
        "<html><head>"
        "<script src='https://cdn.app.example.test/app.js'></script>"
        "<script src='http://insecure.cdn.test/lib.js'></script>"
        "<script src='//proto-rel.cdn.test/a.js'></script>"
        "<script src='https://unpkg.com/pkg@latest/dist/pkg.js'></script>"
        "<script src='https://cdn.safe.test/v1.2.3.js' integrity='sha384-abc' crossorigin='anonymous'></script>"
        "</head></html>"
    )
    p = tmp_path / "index.html"
    p.write_text(html, encoding="utf-8")
    res = _run("--input", str(p), "--first-party-host", "app.example.test", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert "cdn.app.example.test" not in data["metadata"]["third_party_hosts"]
    assert "unpkg.com" in data["metadata"]["third_party_hosts"]
    rules = {f["rule_id"] for f in data["findings"]}
    assert {"TP-HTTP-RESOURCE", "TP-PROTOCOL-RELATIVE", "TP-MISSING-SRI", "TP-FLOATING-VERSION"} <= rules
