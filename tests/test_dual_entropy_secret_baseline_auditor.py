from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "dual_entropy_secret_baseline_auditor.py"


def _load():
    spec = importlib.util.spec_from_file_location("dual_entropy_secret_baseline_auditor", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_detects_keyword_hex_b64_ignores_allowlist_and_redacts(tmp_path: Path) -> None:
    sample = tmp_path / "cfg.py"
    raw_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    raw_b64 = "Qk9vZ2xlVGVzdFBheWxvYWRTdHJpbmc5ODc2NTQzMjEwYWJjZA=="
    raw_kw = "superSecretValue123456"
    sample.write_text(
        "\n".join(
            [
                f'api_key = "{raw_kw}"',
                f'h = "{raw_hex}"',
                f'b = "{raw_b64}"',
                'ignored = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"  # pragma: allowlist secret',
                'safe_ph = "changeme_placeholder_token"',
            ]
        ),
        encoding="utf-8",
    )
    baseline_path = tmp_path / "baseline.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--input", str(sample), "--write-baseline", str(baseline_path), "--format", "json", "--fail-on-findings"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    out = proc.stdout
    # Strict redaction: none of the raw secrets appear in stdout or baseline!
    assert raw_kw not in out and raw_hex not in out and raw_b64 not in out
    btext = baseline_path.read_text(encoding="utf-8")
    assert raw_kw not in btext and raw_hex not in btext and raw_b64 not in btext

    data = json.loads(out)
    rule_ids = {f["rule_id"] for f in data["findings"]}
    assert "DSEC-KEYWORD-ASSIGN" in rule_ids
    assert "DSEC-HEX-HIGH-ENTROPY" in rule_ids
    assert "DSEC-BASE64-HIGH-ENTROPY" in rule_ids

    # Re-run with baseline suppresses all previous findings
    proc2 = subprocess.run(
        [sys.executable, str(SCRIPT), "--input", str(sample), "--baseline", str(baseline_path), "--format", "json", "--fail-on-findings"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0
    data2 = json.loads(proc2.stdout)
    assert data2["metadata"]["new_findings"] == 0
    assert data2["metadata"]["baselined_suppressed"] >= 3


def test_missing_input_exits_2(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path / "missing.py")], capture_output=True, text=True)
    assert proc.returncode == 2
