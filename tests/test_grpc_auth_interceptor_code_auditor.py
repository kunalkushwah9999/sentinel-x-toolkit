from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "grpc_auth_interceptor_code_auditor.py"


def test_detects_insecure_port_reflection_and_missing_interceptor(tmp_path: Path) -> None:
    f = tmp_path / "srv.py"
    f.write_text("server = grpc.server(pool)\nreflection.enable_server_reflection()\nserver.add_insecure_port('[::]:50051')\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"GRPC-INSECURE-PORT", "GRPC-REFLECTION-ENABLED", "GRPC-NO-AUTH-INTERCEPTOR"}.issubset(ids)
