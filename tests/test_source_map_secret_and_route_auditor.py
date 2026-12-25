from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "source_map_secret_and_route_auditor.py"


def test_inspects_sourcemap_and_redacts_secrets(tmp_path: Path) -> None:
    secret_val = "HardcodedFrontendSecret123456"
    smap = {
        "version": 3,
        "mappings": "AAAA",
        "sources": ["src/admin.ts"],
        "sourcesContent": [f"fetch('/api/admin/users'); const api_key = '{secret_val}';"],
    }
    p = tmp_path / "app.js.map"
    p.write_text(json.dumps(smap), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_val not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "SRCMAP-SOURCES-CONTENT-EMBEDDED",
        "SRCMAP-HIDDEN-PRIVILEGED-ROUTES",
        "SRCMAP-SECRET-CANDIDATES",
    }.issubset(ids)
