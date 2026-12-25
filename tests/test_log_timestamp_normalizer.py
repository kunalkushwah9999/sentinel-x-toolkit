from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/log_timestamp_normalizer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_normalizes_and_sorts_mixed_timezones_and_epoch(tmp_path: Path) -> None:
    inp = tmp_path / "mixed.jsonl"
    inp.write_text(
        "\n".join([
            json.dumps({"event": "late", "timestamp": "2026-12-25T12:00:00Z"}),
            json.dumps({"event": "early_ist", "timestamp": "2026-12-25T15:00:00+05:30"}),  # 09:30Z
            json.dumps({"event": "mid_epoch", "ts": 1798196400}),  # 2026-12-25T11:00:00Z
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(inp))
    assert res.returncode == 0
    rows = [json.loads(ln) for ln in res.stdout.splitlines() if ln.strip()]
    assert [r["event"] for r in rows] == ["early_ist", "mid_epoch", "late"]
    assert rows[0]["timestamp_utc"].startswith("2026-12-25T09:30:00")
