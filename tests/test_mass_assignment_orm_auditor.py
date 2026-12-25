from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "mass_assignment_orm_auditor.py"


def test_detects_multi_language_mass_assignment(tmp_path: Path) -> None:
    (tmp_path / "views.py").write_text(
        "\n".join(
            [
                "class Meta:",
                "    fields = '__all__'",
                "User.objects.create(**request.data)",
                "setattr(user, k, v)",
                "model_config = ConfigDict(extra='allow')",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "ctrl.js").write_text("User.findByIdAndUpdate(id, req.body);\nprisma.user.create({ data: { ...req.body } });\n", encoding="utf-8")
    (tmp_path / "ctrl.rb").write_text("User.create(params.permit!)\n", encoding="utf-8")
    (tmp_path / "User.php").write_text("<?php protected $guarded = []; ?>\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "MASS-ASSIGN-DJANGO-ALL-FIELDS",
        "MASS-ASSIGN-PY-KWARGS-UNPACK",
        "MASS-ASSIGN-PY-SETATTR-LOOP",
        "MASS-ASSIGN-PYDANTIC-EXTRA-ALLOW",
        "MASS-ASSIGN-JS-ORM-REQ-BODY",
        "MASS-ASSIGN-JS-SPREAD-BODY",
        "MASS-ASSIGN-RAILS-PERMIT-BANG",
        "MASS-ASSIGN-LARAVEL-UNGUARDED",
    }.issubset(ids)
