#!/usr/bin/env python3
"""Generate CycloneDX v1.5 JSON SBOMs offline from Python and npm manifests.

Supports:
- `requirements.txt` (extracts pinned versions and `--hash=sha256:...` digests)
- `pyproject.toml` (PEP 621 `project.dependencies` + `optional-dependencies`)
- `package.json` (`dependencies` + `devDependencies`)
- `package-lock.json` (v2/v3 `packages` with `integrity` SRI hashes!)

Emits valid CycloneDX 1.5 JSON with Package URLs (PURLs), `bom-ref`, serial URN,
UTC timestamp, and metadata tool info.

Usage example:
    python3 scripts/08_source_deps_secrets/sbom_cyclonedx_generator.py \
        --input requirements.txt --name my-service --version 1.0.0 --output sbom.cdx.json

Limitations & false-positive notes:
- Unpinned version ranges in `requirements.txt`/`pyproject.toml`/`package.json`
  cannot yield resolved transitive dependencies; feed lockfiles for full coverage.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    atomic_write_text,
    configure_logging,
)

TOOL_NAME = "sbom_cyclonedx_generator"
TOOL_VERSION = "0.1.0"
REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==\s*([A-Za-z0-9._+\-]+))?")
HASH_RE = re.compile(r"--hash=(sha256|sha512):([0-9a-fA-F]+)")


def _pypi_purl(name: str, version: str | None) -> str:
    norm = re.sub(r"[-_.]+", "-", name).lower()
    return f"pkg:pypi/{norm}@{version}" if version else f"pkg:pypi/{norm}"


def _npm_purl(name: str, version: str | None) -> str:
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        enc = f"%40{quote(scope[1:], safe='')}/{quote(pkg, safe='')}"
    else:
        enc = quote(name, safe="")
    return f"pkg:npm/{enc}@{version}" if version else f"pkg:npm/{enc}"


def _sri_to_cdx_hash(integrity: str) -> dict[str, str] | None:
    if "-" not in integrity:
        return None
    alg, b64val = integrity.split("-", 1)
    alg_map = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
    if alg.lower() not in alg_map:
        return None
    try:
        hex_digest = base64.b64decode(b64val).hex()
        return {"alg": alg_map[alg.lower()], "content": hex_digest}
    except Exception:
        return None


def _parse_requirements(text: str) -> list[dict[str, Any]]:
    comps: list[dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        hashes = [{"alg": f"SHA-{a[3:]}", "content": d.lower()} for a, d in HASH_RE.findall(line)]
        clean = re.sub(r"--hash=\S+", "", line).split(";", 1)[0].strip()
        m = REQ_RE.match(clean)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        purl = _pypi_purl(name, ver)
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "purl": purl,
        }
        if ver:
            comp["version"] = ver
        if hashes:
            comp["hashes"] = hashes
        comps.append(comp)
    return comps


def _parse_pyproject(text: str) -> list[dict[str, Any]]:
    data = tomllib.loads(text)
    specs = list((data.get("project") or {}).get("dependencies") or [])
    for group_vals in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
        if isinstance(group_vals, list):
            specs.extend(group_vals)
    return _parse_requirements("\n".join(str(s) for s in specs))


def _parse_npm_json(text: str, filename: str) -> list[dict[str, Any]]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"{filename} root must be a JSON object.")
    comps: list[dict[str, Any]] = []
    if filename.endswith("package-lock.json") and isinstance(data.get("packages"), dict):
        for pkg_path, meta in sorted(data["packages"].items()):
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = pkg_path.split("node_modules/")[-1]
            ver = meta.get("version")
            purl = _npm_purl(name, str(ver) if ver else None)
            comp: dict[str, Any] = {"type": "library", "bom-ref": purl, "name": name, "purl": purl}
            if ver:
                comp["version"] = str(ver)
            if meta.get("integrity"):
                h = _sri_to_cdx_hash(str(meta["integrity"]))
                if h:
                    comp["hashes"] = [h]
            comps.append(comp)
        return comps

    for section in ("dependencies", "devDependencies"):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        scope_val = "optional" if section == "devDependencies" else "required"
        for name, spec in sorted(block.items()):
            s_str = str(spec).strip()
            ver = s_str if re.match(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$", s_str) else s_str.lstrip("^~")
            purl = _npm_purl(str(name), ver if re.match(r"^\d+\.\d+\.\d+", ver) else None)
            comp = {"type": "library", "bom-ref": purl, "name": str(name), "scope": scope_val, "purl": purl}
            if re.match(r"^\d+\.\d+\.\d+", ver):
                comp["version"] = ver
            comps.append(comp)
    return comps


def generate_sbom(manifest: Path, app_name: str, app_version: str) -> dict[str, Any]:
    text = manifest.read_text(encoding="utf-8")
    lname = manifest.name.lower()
    if lname.endswith(".toml"):
        raw_comps = _parse_pyproject(text)
    elif lname.endswith(".json"):
        raw_comps = _parse_npm_json(text, lname)
    else:
        raw_comps = _parse_requirements(text)

    # Deduplicate deterministically by bom-ref
    dedup: dict[str, dict[str, Any]] = {}
    for c in raw_comps:
        dedup[c["bom-ref"]] = c
    comps = [dedup[k] for k in sorted(dedup.keys())]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": [{"vendor": "SENTINEL-X", "name": TOOL_NAME, "version": TOOL_VERSION}],
            "component": {"type": "application", "name": app_name, "version": app_version},
        },
        "components": comps,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate CycloneDX v1.5 JSON SBOM offline.")
    parser.add_argument("--input", required=True, help="requirements.txt, pyproject.toml, package.json, or package-lock.json.")
    parser.add_argument("--name", default="application", help="Application metadata component name.")
    parser.add_argument("--app-version", default="0.0.0", help="Application metadata component version.")
    parser.add_argument("--output", help="Output .cdx.json path (prints to stdout if omitted).")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Manifest not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        sbom = generate_sbom(path, args.name, args.app_version)
        rendered = json.dumps(sbom, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            atomic_write_text(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except (ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        logger.error("Invalid manifest: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
