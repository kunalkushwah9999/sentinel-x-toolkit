from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "go_http_gin_echo_security_auditor.py"


def test_detects_go_web_security_findings(tmp_path: Path) -> None:
    (tmp_path / "main.go").write_text(
        "\n".join(
            [
                "package main",
                "func main() {",
                "  cfg := &tls.Config{InsecureSkipVerify: true}",
                '  db.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))',
                '  exec.Command("sh", "-c", userCmd)',
                "  http.Get(targetURL)",
                "  srv := &http.Server{Addr: \":8080\"}",
                "  cors := Config{AllowAllOrigins: true, AllowCredentials: true}",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "GO-TLS-SKIP-VERIFY",
        "GO-SQL-SPRINTF",
        "GO-SHELL-DASH-C",
        "GO-HTTP-DYNAMIC-URL",
        "GO-HTTP-NO-READHEADERTIMEOUT",
        "GO-CORS-WILDCARD-CREDS",
    }.issubset(ids)
