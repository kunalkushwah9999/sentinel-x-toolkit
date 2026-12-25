from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/js_open_redirect_sink_scan.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_unvalidated_and_naive_slash_while_allowing_strong_guard(tmp_path: Path) -> None:
    vuln = tmp_path / "redir.js"
    vuln.write_text(
        "\n".join([
            "const next = new URLSearchParams(location.search).get('next');",
            "window.location.href = next;",
            "const goto = req.query.returnTo;",
            "if (goto.startsWith('/')) {",
            "  res.redirect(goto);",
            "}",
            "window.location.replace(document.referrer);",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(vuln), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"JS-REDIRECT-UNVALIDATED-SINK", "JS-REDIRECT-NAIVE-PREFIX"} <= rules

    safe = tmp_path / "safe.js"
    safe.write_text(
        "\n".join([
            "const next = new URLSearchParams(location.search).get('next');",
            "if (next.startsWith('/') && !next.startsWith('//')) {",
            "  window.location.assign(next);",
            "}",
            "const target = req.query.to;",
            "if (new URL(target, location.origin).origin === window.location.origin) {",
            "  window.location.href = target;",
            "}",
        ]),
        encoding="utf-8",
    )
    res_safe = _run("--input", str(safe), "--format", "json", "--fail-on-findings")
    assert res_safe.returncode == 0
    assert json.loads(res_safe.stdout)["findings"] == []
