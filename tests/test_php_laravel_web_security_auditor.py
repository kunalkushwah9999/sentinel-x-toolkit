from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "php_laravel_web_security_auditor.py"


def test_detects_php_laravel_risks(tmp_path: Path) -> None:
    (tmp_path / "Ctrl.php").write_text(
        "\n".join(
            [
                "<?php",
                "unserialize($_POST['data']);",
                "eval($code);",
                "extract($_GET);",
                'DB::raw("SELECT * FROM users WHERE name = $name");',
                "{!! $userHtml !!}",
                "shell_exec($_GET['cmd']);",
                "'allowed_origins' => ['*'], 'supports_credentials' => true",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("APP_DEBUG=true\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "PHP-UNSERIALIZE",
        "PHP-EVAL-CODE",
        "PHP-EXTRACT-SUPERGLOBAL",
        "LARAVEL-RAW-SQL-INTERP",
        "LARAVEL-BLADE-UNESCAPED",
        "PHP-CMD-SUPERGLOBAL",
        "LARAVEL-APP-DEBUG-TRUE",
        "LARAVEL-CORS-WILDCARD-CREDS",
    }.issubset(ids)
