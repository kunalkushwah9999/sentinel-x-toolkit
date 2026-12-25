from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "webhook_hmac_signature_auditor.py"


def test_detects_missing_hmac_non_const_reserialized_and_replay(tmp_path: Path) -> None:
    no_sig = tmp_path / "wh_none.py"
    no_sig.write_text("def handle_webhook(payload):\n    process_order(payload)\n", encoding="utf-8")

    weak_sig = tmp_path / "wh_weak.py"
    weak_sig.write_text(
        "\n".join(
            [
                "def handle_webhook(request):",
                "    expected_sig = hmac.new(KEY, json.dumps(request.json).encode(), 'sha256').hexdigest()",
                "    if signature == expected_sig:",
                "        return 'ok'",
            ]
        ),
        encoding="utf-8",
    )

    good_sig = tmp_path / "wh_good.py"
    good_sig.write_text(
        "\n".join(
            [
                "def handle_webhook(request, timestamp):",
                "    check_tolerance(timestamp)",
                "    sig = hmac.new(KEY, request.get_data(), 'sha256').hexdigest()",
                "    return hmac.compare_digest(sig, request.headers['X-Hub-Signature-256'])",
            ]
        ),
        encoding="utf-8",
    )

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = {f["rule_id"] for f in findings}
    targets = " ".join(f["target"] for f in findings)
    assert {
        "WEBHOOK-NO-SIGNATURE-CHECK",
        "WEBHOOK-NON-CONST-COMPARE",
        "WEBHOOK-RESERIALIZED-BODY",
        "WEBHOOK-NO-REPLAY-WINDOW",
    }.issubset(ids)
    assert "wh_good.py" not in targets
