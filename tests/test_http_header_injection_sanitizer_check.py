from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/http_header_injection_sanitizer_check.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_crlf_and_dynamic_proxy_headers(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("add_header Access-Control-Allow-Origin $http_origin;\n", encoding="utf-8")
    (tmp_path / "handler.js").write_text(
        "res.setHeader('Location', req.query.next);\nres.setHeader('X-Custom', 'a\\r\\nInjected: 1');\n",
        encoding="utf-8",
    )
    (tmp_path / "safe.js").write_text(
        "const val = String(req.query.tag).replace(/[\\r\\n]/g, '');\nres.setHeader('X-Tag', val);\n",
        encoding="utf-8",
    )
    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    rules = {f["rule_id"] for f in findings}
    assert {"HDR-INJ-PROXY-DYNAMIC", "HDR-INJ-UNSANITIZED-INPUT", "HDR-INJ-LITERAL-CRLF"} <= rules
    assert not any("safe.js" in f["target"] for f in findings)
