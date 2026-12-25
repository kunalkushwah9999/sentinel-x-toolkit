from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "hf_cwe_patch_diff_analyzer.py"


def test_decodes_b64_diffs_and_filters_cwe(tmp_path: Path) -> None:
    diff1 = "\n".join(
        [
            "--- a/app/views.py",
            "+++ b/app/views.py",
            "@@ -1,2 +1,3 @@",
            "-return obj",
            "+if obj.owner_id != user.id: raise PermissionError()",
            "+return obj",
        ]
    )
    diff2 = "--- a/web/page.js\n+++ b/web/page.js\n-el.innerHTML = x\n+el.textContent = x\n"
    records = [
        {
            "id": "CVE-2026-0001",
            "description": "Missing ownership check",
            "cwe": ["CWE-862", "CWE-639"],
            "patches": [{"url": "https://example.test/commit/1", "patch_text_b64": base64.b64encode(diff1.encode()).decode()}],
        },
        {
            "id": "CVE-2026-0002",
            "description": "XSS fix",
            "cwe": ["CWE-79"],
            "patches": [{"url": "https://example.test/commit/2", "patch_text_b64": base64.b64encode(diff2.encode()).decode()}],
        },
    ]
    jsonl = tmp_path / "patches.jsonl"
    jsonl.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(jsonl), "--cwe", "CWE-862", "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 0
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["records_total"] == 2
    assert meta["records_matched"] == 1
    assert meta["top_cwes"]["CWE-862"] == 1
    assert meta["top_patched_extensions"][".py"] == 1
    summary = meta["summaries"][0]
    assert summary["files_touched"] == ["app/views.py"]
    assert summary["lines_added"] == 2
    assert summary["lines_removed"] == 1


def test_invalid_jsonl_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not-json\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad)], capture_output=True, text=True)
    assert proc.returncode == 2
