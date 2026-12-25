from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "django_settings_security_auditor.py"


def test_audits_django_settings_and_redacts_secret(tmp_path: Path) -> None:
    secret_val = "django-super-secret-value-1234"
    s = tmp_path / "settings.py"
    s.write_text(
        "\n".join(
            [
                "DEBUG = True",
                "ALLOWED_HOSTS = ['*']",
                f"SECRET_KEY = '{secret_val}'",
                "SESSION_COOKIE_SECURE = False",
                "CSRF_COOKIE_SECURE = False",
                "SESSION_COOKIE_HTTPONLY = False",
                "SECURE_SSL_REDIRECT = False",
                "CORS_ALLOW_ALL_ORIGINS = True",
                "SECURE_HSTS_SECONDS = 60",
                "X_FRAME_OPTIONS = 'ALLOWALL'",
                "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(s), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_val not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "DJANGO-DEBUG-TRUE",
        "DJANGO-ALLOWED-HOSTS-WILDCARD",
        "DJANGO-HARDCODED-SECRET-KEY",
        "DJANGO-SESSION-COOKIE-INSECURE",
        "DJANGO-CSRF-COOKIE-INSECURE",
        "DJANGO-SESSION-COOKIE-NO-HTTPONLY",
        "DJANGO-SSL-REDIRECT-DISABLED",
        "DJANGO-CORS-ALLOW-ALL",
        "DJANGO-HSTS-LOW",
        "DJANGO-XFO-ALLOWALL",
        "DJANGO-WEAK-PASSWORD-HASHER",
    }.issubset(ids)
