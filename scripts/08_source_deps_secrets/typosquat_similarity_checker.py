#!/usr/bin/env python3
"""Flag dependency names closely resembling popular Python/npm packages (offline typosquat check).

Computes Damerau-Levenshtein edit distance (catching adjacent transpositions like `reqeusts`,
missing/extra chars like `expresss`, or homoglyph swaps like `urlib3`) against a curated
offline reference list for PyPI and npm (and supports `--watchlist` custom internal names).

Usage example:
    python3 scripts/08_source_deps_secrets/typosquat_similarity_checker.py \
        --input requirements.txt --format json

Limitations & false-positive notes:
- Edit-distance similarity flags review candidates only; many legitimate packages share short
  edit distances with popular libraries (e.g., `boto` vs `boto3`, `yaml` vs `ruamel`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "typosquat_similarity_checker"
TOOL_VERSION = "0.1.0"

POPULAR_PYPI = {
    "requests", "urllib3", "flask", "django", "fastapi", "pydantic", "sqlalchemy", "boto3",
    "botocore", "cryptography", "pyyaml", "numpy", "pandas", "pytest", "pillow", "jinja2",
    "certifi", "charset-normalizer", "click", "httpx", "aiohttp", "celery", "redis", "psycopg2",
    "pyjwt", "paramiko", "beautifulsoup4", "scikit-learn", "tensorflow", "torch",
}
POPULAR_NPM = {
    "express", "lodash", "react", "react-dom", "axios", "typescript", "webpack", "eslint",
    "prettier", "next", "chalk", "commander", "moment", "dayjs", "dotenv", "cors", "helmet",
    "jsonwebtoken", "bcrypt", "bcryptjs", "zod", "mongoose", "sequelize", "prisma", "socket.io",
    "jest", "vitest", "vite", "tailwindcss", "uuid",
}
REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if abs(la - lb) > 2:
        return 3
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _extract_names(path: Path) -> tuple[list[str], str]:
    text = path.read_text(encoding="utf-8")
    if path.name == "package.json":
        data = json.loads(text)
        names = list((data.get("dependencies") or {}).keys()) + list((data.get("devDependencies") or {}).keys())
        return names, "npm"
    names = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = REQ_NAME_RE.match(s)
        if m:
            names.append(m.group(1))
    return names, "pypi"


def check_typosquats(names: list[str], reference: set[str], target: str, max_dist: int = 1) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    ref_sorted = sorted(r.lower() for r in reference)
    ref_set = set(ref_sorted)
    seen: set[tuple[str, str]] = set()

    for raw in names:
        nm = raw.strip().lower()
        if not nm or nm in ref_set or len(nm) < 4:
            continue
        # Normalize hyphen/underscore confusion
        norm_nm = nm.replace("_", "-")
        for ref in ref_sorted:
            norm_ref = ref.replace("_", "-")
            if norm_nm == norm_ref and nm != ref:
                findings.append(Finding("TYPOSQUAT-SEPARATOR-SWAP", f"Package '{raw}' differs from '{ref}' only by '-'/'_'", "high", "potential", raw, "Check whether package name uses the official canonical separator.", f"Verify intended package '{ref}' in official registry docs.", "CWE-829", "medium"))
                continue
            dist = _damerau_levenshtein(norm_nm, norm_ref)
            if 1 <= dist <= max_dist and abs(len(norm_nm) - len(norm_ref)) <= max_dist:
                if (raw, ref) not in seen:
                    seen.add((raw, ref))
                    findings.append(Finding("TYPOSQUAT-SIMILAR-NAME", f"Package '{raw}' is edit-distance {dist} from popular package '{ref}'", "medium" if dist == 1 else "low", "potential", raw, "Name closely resembles a widely used library; verify publisher, downloads, and repository URL.", f"Confirm '{raw}' is intentional and not a typo for '{ref}'.", "CWE-829", "medium" if dist == 1 else "low", evidence={"distance": dist, "similar_to": ref}, false_positive_notes="Legitimate sibling packages or forks can be 1 edit apart."))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"packages_checked": len(names), "reference_size": len(ref_sorted), "max_distance": max_dist},
        limitations=["Compares against a curated offline reference list; extend via --watchlist for internal packages."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check dependency names for typosquat similarity offline.")
    parser.add_argument("--input", required=True, help="requirements.txt or package.json file.")
    parser.add_argument("--watchlist", help="Optional TXT file with additional protected package names.")
    parser.add_argument("--max-distance", type=int, choices=(1, 2), default=1)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        names, eco = _extract_names(path)
        ref = set(POPULAR_NPM if eco == "npm" else POPULAR_PYPI)
        if args.watchlist:
            ref.update(ln.strip().lower() for ln in Path(args.watchlist).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#"))
        report = check_typosquats(names, ref, str(path), max_dist=args.max_distance)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
