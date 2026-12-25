from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "image_processing_magick_svg_auditor.py"


def test_detects_image_processing_flaws(tmp_path: Path) -> None:
    (tmp_path / "img.py").write_text(
        "\n".join(
            [
                "subprocess.run(['convert', inp, out])",
                "Image.MAX_IMAGE_PIXELS = None",
                "cairosvg.svg2png(bytestring=b, unsafe=True)",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "img.js").write_text("sharp(buf, { limitInputPixels: false });\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "IMG-SHELL-IMAGEMAGICK-GS",
        "IMG-PILLOW-MAX-PIXELS-OFF",
        "IMG-CAIROSVG-UNSAFE",
        "IMG-SHARP-LIMIT-PIXELS-OFF",
    }.issubset(ids)
