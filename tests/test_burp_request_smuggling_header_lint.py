from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "burp_request_smuggling_header_lint.py"


def test_detects_cl_te_dup_cl_obfuscated_te_dup_host_and_bare_lf(tmp_path: Path) -> None:
    raw = (
        b"POST / HTTP/1.1\r\n"
        b"Host: a.example.test\r\n"
        b"Host: b.example.test\r\n"
        b"Content-Length: 5\r\n"
        b"Content-Length: 10\r\n"
        b"Transfer-Encoding: \tchunked\n\r\n0\r\n\r\n"
    )
    p = tmp_path / "req.txt"
    p.write_bytes(raw)
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "HTTP-FRAMING-CL-AND-TE",
        "HTTP-FRAMING-DUP-CL",
        "HTTP-FRAMING-OBFUSCATED-TE",
        "HTTP-FRAMING-DUP-HOST",
        "HTTP-FRAMING-BARE-LF",
    }.issubset(ids)
