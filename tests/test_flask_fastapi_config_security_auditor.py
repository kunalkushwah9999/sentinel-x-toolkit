from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "flask_fastapi_config_security_auditor.py"


def test_audits_flask_and_fastapi_configs(tmp_path: Path) -> None:
    secret_val = "flask-hardcoded-key-98765"
    f = tmp_path / "flask_app.py"
    f.write_text(
        "\n".join(
            [
                "app = Flask(__name__)",
                f"app.config['SECRET_KEY'] = '{secret_val}'",
                "app.config['SESSION_COOKIE_SECURE'] = False",
                "app.config['SESSION_COOKIE_HTTPONLY'] = False",
                "app.config['WTF_CSRF_ENABLED'] = False",
                "CORS(app)",
                "app.run(debug=True)",
            ]
        ),
        encoding="utf-8",
    )
    fa = tmp_path / "fastapi_app.py"
    fa.write_text(
        "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n",
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_val not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "FLASK-DEBUG-TRUE",
        "FLASK-SECRET-HARDCODED",
        "FLASK-COOKIE-SECURE-OFF",
        "FLASK-COOKIE-HTTPONLY-OFF",
        "FLASK-CSRF-DISABLED",
        "FLASK-CORS-OPEN-ALL",
        "FASTAPI-CORS-WILDCARD-CREDS",
        "FASTAPI-NO-TRUSTED-HOST",
    }.issubset(ids)
