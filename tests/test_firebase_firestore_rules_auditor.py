from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "firebase_firestore_rules_auditor.py"


def test_detects_open_firebase_rules(tmp_path: Path) -> None:
    rules = "\n".join(
        [
            "service firebase.storage {",
            "  allow read, write: if true;",
            "  allow write: if request.auth != null;",
            "  allow read: if request.time < timestamp.date(2027, 1, 1);",
            "}",
        ]
    )
    p = tmp_path / "storage.rules"
    p.write_text(rules, encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "FIREBASE-ALLOW-ALL-TRUE",
        "FIREBASE-AUTH-NO-OWNER",
        "FIREBASE-TEST-MODE-DATE-RULE",
        "FIREBASE-STORAGE-NO-TYPE-SIZE",
    }.issubset(ids)
