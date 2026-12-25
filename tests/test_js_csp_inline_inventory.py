from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_csp_inline_inventory.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_computes_exact_csp_hashes_and_skips_json_ld(tmp_path: Path) -> None:
    inline_js = "console.log('hi');"
    expected_hash = "'sha256-" + base64.b64encode(hashlib.sha256(inline_js.encode("utf-8")).digest()).decode("ascii") + "'"
    html = (
        "<html><head>"
        f"<script>{inline_js}</script>"
        "<script nonce='abc123'>console.log('nonced');</script>"
        "<script type='application/ld+json'>{\"@context\":\"https://schema.org\"}</script>"
        "<style>body { color: black; }</style>"
        "</head><body>"
        "<button onclick='doThing()'>Go</button>"
        "<a href='javascript:void(0)'>Link</a>"
        "</body></html>"
    )
    p = tmp_path / "index.html"
    p.write_text(html, encoding="utf-8")

    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "console.log('hi')" not in res.stdout
    data = json.loads(res.stdout)
    assert data["metadata"]["unique_script_hashes"] == [expected_hash]
    assert data["metadata"]["inline_event_handlers"] == 1
    assert data["metadata"]["javascript_uris"] == 1
    assert len(data["metadata"]["unique_style_hashes"]) == 1
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"CSP-INLINE-SCRIPT", "CSP-INLINE-EVENT-HANDLER", "CSP-JAVASCRIPT-URI", "CSP-INLINE-STYLE"}
