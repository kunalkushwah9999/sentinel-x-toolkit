from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/csrf_middleware_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_django_flask_spring_rails_csrf_issues(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        "\n".join([
            "MIDDLEWARE = [",
            "    'django.middleware.security.SecurityMiddleware',",
            "    # 'django.middleware.csrf.CsrfViewMiddleware',",
            "]",
            "CSRF_COOKIE_SECURE = False",
            "CSRF_TRUSTED_ORIGINS = ['https://*.example.test']",
            "WTF_CSRF_ENABLED = False",
            "@csrf_exempt",
            "def hook(req): pass",
        ]),
        encoding="utf-8",
    )
    (tmp_path / "SecurityConfig.java").write_text("http.csrf(csrf -> csrf.disable());\n", encoding="utf-8")
    (tmp_path / "app_controller.rb").write_text("skip_before_action :verify_authenticity_token\n", encoding="utf-8")

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "CSRF-DJANGO-MIDDLEWARE-MISSING",
        "CSRF-DJANGO-MIDDLEWARE-DISABLED",
        "CSRF-DJANGO-COOKIE-INSECURE",
        "CSRF-DJANGO-TRUSTED-WILDCARD",
        "CSRF-FLASK-DISABLED",
        "CSRF-DJANGO-EXEMPT",
        "CSRF-SPRING-DISABLED",
        "CSRF-RAILS-SKIP",
    } <= rules


def test_test_path_downgrades_severity_and_clean_django_passes(tmp_path: Path) -> None:
    clean = tmp_path / "clean_settings.py"
    clean.write_text(
        "MIDDLEWARE = ['django.middleware.csrf.CsrfViewMiddleware']\nCSRF_COOKIE_SECURE = True\n",
        encoding="utf-8",
    )
    res = _run("--input", str(clean), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0
    assert json.loads(res.stdout)["findings"] == []

    tdir = tmp_path / "tests"
    tdir.mkdir()
    (tdir / "test_cfg.py").write_text("WTF_CSRF_ENABLED = False\n", encoding="utf-8")
    res_t = _run("--input", str(tdir), "--format", "json")
    f = json.loads(res_t.stdout)["findings"][0]
    assert f["severity"] == "low"
    assert f["confidence"] == "low"
