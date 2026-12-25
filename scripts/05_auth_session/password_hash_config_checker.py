#!/usr/bin/env python3
"""Audit password hashing configurations and source code against OWASP Password Storage minimums.

Checks Argon2id/Argon2i/Argon2d, bcrypt, scrypt, and PBKDF2 parameters in source code,
JSON/YAML/INI/env configs, and Django/Node/Python settings, and flags fast/broken digests
(MD5, SHA-1, SHA-256/512 used for password hashing, plaintext comparisons, static salts).

OWASP Password Storage Cheat Sheet minimums checked:
- Argon2id: memory >= 19 MiB (19456 KiB), iterations >= 2, parallelism >= 1
- bcrypt: work factor (cost / rounds) >= 10 (12+ recommended)
- scrypt: N >= 2^15 (32768) with r >= 8, p >= 1 (or N >= 16384 with higher r)
- PBKDF2-HMAC-SHA256: iterations >= 600,000; SHA-512 >= 210,000; SHA-1 >= 1,300,000

Privacy & safety guarantee:
- Never echoes raw password literals, salt literals, or full hash strings.

Usage example:
    python3 scripts/05_auth_session/password_hash_config_checker.py \
        --input ./src --format json --fail-on-findings

Limitations & false-positive notes:
- Static heuristics may flag non-password uses of MD5/SHA-1 (e.g., cache keys) if variable
  or function names contain 'password'/'passwd'/'pwd'/'passhash'.
- Django/framework defaults not overridden in scanned files are not evaluated automatically.
"""

from __future__ import annotations

import argparse
import math
import re
import sys
from pathlib import Path
from typing import Any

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

TOOL_NAME = "password_hash_config_checker"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".mypy_cache"}
SCAN_EXTS = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php",
    ".cs", ".rs", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".properties", ".xml",
}
MAX_FILE_BYTES = 1_500_000

PW_CONTEXT_RE = re.compile(r"\b(password|passwd|passphrase|pwd|pass_hash|pw_hash|user_secret|credential)\b", re.I)
FAST_HASH_RE = re.compile(
    r"\b(hashlib\.(md5|sha1|sha224|sha256|sha384|sha512)|"
    r"crypto\.createHash\(['\"](md5|sha1|sha256|sha512)['\"]\)|"
    r"MessageDigest\.getInstance\(['\"](MD5|SHA-?1|SHA-?256|SHA-?512)['\"]\)|"
    r"md5\s*\(|sha1\s*\(|Digest::(MD5|SHA1)|"
    r"(?:PASSWORD_HASHERS|hash_alg(?:orithm)?|password_algo)\s*[:=].{0,40}\b(md5|sha1|unsalted|plaintext))\b",
    re.I,
)
DJANGO_WEAK_HASHER_RE = re.compile(
    r"django\.contrib\.auth\.hashers\.(MD5PasswordHasher|SHA1PasswordHasher|UnsaltedMD5PasswordHasher|UnsaltedSHA1PasswordHasher|CryptPasswordHasher)"
)
PLAINTEXT_PW_CMP_RE = re.compile(
    r"\b(password|passwd|pwd)\s*(==|===|!=|!==)\s*['\"]?[A-Za-z_][A-Za-z0-9_.]*?(password|passwd|stored_pw|db_password|expected)",
    re.I,
)

# Parameter extractors
BCRYPT_ROUNDS_RE = re.compile(
    r"\b(?:bcrypt\.(?:gensalt|genSalt|genSaltSync)\s*\(\s*(?:rounds\s*=\s*)?(\d{1,2})\b|"
    r"bcrypt\.(?:hash|hashSync)\s*\([^,]+,\s*(\d{1,2})\s*\)|"
    r"BCRYPT_(?:LOG_ROUNDS|COST|ROUNDS)\s*[:=]\s*['\"]?(\d{1,2})\b|"
    r"BCryptPasswordEncoder\s*\(\s*(\d{1,2})\s*\))",
    re.I,
)
BCRYPT_HASH_PREFIX_RE = re.compile(r"\$2[abxy]?\$(\d{2})\$")

ARGON2_RE = re.compile(r"\b(argon2id|argon2i|argon2d|PasswordHasher)\b", re.I)
ARGON2_MEM_RE = re.compile(r"\b(?:memory_cost|memoryCost|memory|mem_cost)\s*[:=]\s*(\d+)\b", re.I)
ARGON2_TIME_RE = re.compile(r"\b(?:time_cost|timeCost|iterations|t_cost)\s*[:=]\s*(\d+)\b", re.I)
ARGON2_PAR_RE = re.compile(r"\b(?:parallelism|threads|p_cost)\s*[:=]\s*(\d+)\b", re.I)

PBKDF2_RE = re.compile(
    r"\b(?:pbkdf2_hmac|pbkdf2Sync|pbkdf2|PBKDF2WithHmac(SHA1|SHA256|SHA512)|PBKDF2PasswordHasher)\b",
    re.I,
)
PBKDF2_ITER_RE = re.compile(
    r"\b(?:iterations|iters|rounds)\s*[:=]\s*(\d[\d_]*)|"
    r"pbkdf2_hmac\((?:[^,\n]+,){3}\s*(\d[\d_]*)\s*(?:,|\))|"
    r"pbkdf2(?:Sync)?\((?:[^,\n]+,){2}\s*(\d[\d_]*)\s*,",
    re.I,
)
PBKDF2_ALG_RE = re.compile(r"\b(sha-?1|sha-?256|sha-?512)\b", re.I)

SCRYPT_RE = re.compile(r"\b(?:hashlib\.scrypt|scryptSync|crypto\.scrypt|ScryptPasswordHasher)\b", re.I)
SCRYPT_N_RE = re.compile(r"\b(?:n|N|cost|cpu_mem_cost)\s*[:=]\s*(2\s*\*\*\s*(\d+)|1\s*<<\s*(\d+)|(\d+))\b")
SCRYPT_R_RE = re.compile(r"\b(?:r|blockSize|block_size)\s*[:=]\s*(\d+)\b")
SCRYPT_P_RE = re.compile(r"\b(?:p|parallelization|parallelism)\s*[:=]\s*(\d+)\b")

STATIC_SALT_RE = re.compile(
    r"\b(?:salt|SALT|PASSWORD_SALT)\s*[:=]\s*b?['\"][^'\"]{4,}['\"]"
)
COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--")

PBKDF2_MINIMUMS = {
    "sha1": 1_300_000,
    "sha256": 600_000,
    "sha512": 210_000,
}


def _parse_int(raw: str | None) -> int | None:
    if not raw:
        return None
    try:
        return int(raw.replace("_", ""))
    except ValueError:
        return None


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    out: list[Path] = []
    for item in sorted(path.rglob("*")):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file() and (item.suffix.lower() in SCAN_EXTS or item.name.startswith(".env")):
            out.append(item)
    return out


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return any(stripped.startswith(p) for p in COMMENT_PREFIXES)


def _is_test_path(path: Path) -> bool:
    low_parts = {p.lower() for p in path.parts}
    return bool(low_parts & {"test", "tests", "__tests__", "spec", "fixtures"}) or path.name.lower().startswith("test_")


def _window_text(lines: list[str], idx: int, span: int = 8) -> str:
    end = min(len(lines), idx + span)
    return "\n".join(lines[idx:end])


def scan_text(content: str, rel_target: str, is_test: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    lines = content.splitlines()
    confidence_base = "low" if is_test else "medium"
    test_note = "Located in a test/fixture path; confirm whether production uses the same config." if is_test else ""

    def add(rule_id: str, line_no: int, title: str, severity: str, status: str, cwe: str, desc: str, rem: str, conf: str | None = None, evidence: dict[str, Any] | None = None, fp: str = "") -> None:
        key = (rule_id, line_no)
        if key in seen:
            return
        seen.add(key)
        note = " ".join(p for p in (fp, test_note) if p)
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity="low" if is_test and severity in ("high", "critical") else severity,
                status=status,
                target=f"{rel_target}:{line_no}",
                description=desc,
                remediation=rem,
                cwe=cwe,
                confidence=conf or confidence_base,
                evidence=evidence or {"line": line_no},
                false_positive_notes=note,
            )
        )

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _is_comment_line(line):
            continue
        low = line.lower()

        # 1. Django weak hashers (unambiguous)
        m_dj = DJANGO_WEAK_HASHER_RE.search(line)
        if m_dj:
            add(
                "PWHASH-DJANGO-WEAK",
                line_no,
                f"Deprecated Django password hasher '{m_dj.group(1)}'",
                "high",
                "potential",
                "CWE-916",
                "Legacy Django hashers use weak or unsalted digests unsuitable for password storage.",
                "Use Argon2PasswordHasher or PBKDF2PasswordHasher with OWASP-aligned iterations.",
                conf="high" if not is_test else "low",
                evidence={"line": line_no, "hasher": m_dj.group(1)},
            )

        # 2. Fast/weak hash functions near password context
        m_fast = FAST_HASH_RE.search(line)
        if m_fast:
            nearby = _window_text(lines, max(0, idx - 2), 5)
            # Exclude PBKDF2 / HMAC lines referencing sha256 as PRF
            if not re.search(r"pbkdf2|hmac|checksum|etag|fingerprint|cache_key|signature", nearby, re.I) and PW_CONTEXT_RE.search(nearby):
                alg = next((g for g in m_fast.groups() if g and g.lower() in {"md5", "sha1", "sha-1", "sha224", "sha256", "sha-256", "sha384", "sha512", "sha-512", "unsalted", "plaintext"}), m_fast.group(1))
                add(
                    "PWHASH-FAST-DIGEST",
                    line_no,
                    f"Fast digest '{alg}' detected in password-related context",
                    "high",
                    "potential",
                    "CWE-916",
                    "General-purpose fast cryptographic hashes allow rapid offline brute-force cracking of passwords.",
                    "Replace with Argon2id (preferred), scrypt, bcrypt, or PBKDF2-HMAC-SHA256 with >= 600,000 iterations.",
                    evidence={"line": line_no, "algorithm": alg},
                    fp="Verify the digest hashes actual passwords rather than tokens, checksums, or cache keys.",
                )

        # 3. Direct plaintext password comparison hint
        if PLAINTEXT_PW_CMP_RE.search(line) and "hash" not in low and "bcrypt" not in low and "verify" not in low:
            add(
                "PWHASH-PLAINTEXT-COMPARE",
                line_no,
                "Possible plaintext password comparison",
                "high",
                "potential",
                "CWE-256",
                "Direct equality checks between password variables suggest unhashed storage or non-constant-time verification.",
                "Store salted adaptive hashes and verify with the KDF library's constant-time verify helper.",
                evidence={"line": line_no},
                fp="May be a client-side confirm-password form check or unit-test assertion.",
            )

        # 4. bcrypt cost factor
        m_bc = BCRYPT_ROUNDS_RE.search(line)
        if m_bc:
            rounds = _parse_int(next((g for g in m_bc.groups() if g), None))
            if rounds is not None and rounds < 10:
                add(
                    "PWHASH-BCRYPT-LOW-COST",
                    line_no,
                    f"bcrypt cost factor ({rounds}) below OWASP minimum (10)",
                    "high" if rounds <= 6 else "medium",
                    "potential",
                    "CWE-916",
                    f"bcrypt work factor {rounds} (2^{rounds} rounds) is below the OWASP minimum of 10 (12+ recommended).",
                    "Increase bcrypt cost factor to at least 10 (target 12+ tuned for ~250-500ms per hash).",
                    conf="high" if not is_test else "low",
                    evidence={"line": line_no, "rounds": rounds, "minimum": 10},
                )
            elif rounds is not None and rounds in (10, 11):
                add(
                    "PWHASH-BCRYPT-MODERATE-COST",
                    line_no,
                    f"bcrypt cost factor ({rounds}) meets minimum but is below recommended 12",
                    "info",
                    "informational",
                    "CWE-916",
                    "Cost 10-11 meets baseline minimums; modern hardware generally supports cost 12+.",
                    "Benchmark and consider raising bcrypt cost to 12 or migrating to Argon2id.",
                    evidence={"line": line_no, "rounds": rounds, "recommended": 12},
                )

        # Check embedded bcrypt hash cost prefix without logging the hash body
        m_bch = BCRYPT_HASH_PREFIX_RE.search(line)
        if m_bch:
            rounds = _parse_int(m_bch.group(1))
            if rounds is not None and rounds < 10:
                add(
                    "PWHASH-BCRYPT-EMBEDDED-LOW-COST",
                    line_no,
                    f"Embedded bcrypt hash uses weak cost factor ({rounds})",
                    "medium",
                    "potential",
                    "CWE-916",
                    "A configured or fixture bcrypt hash specifies a cost factor below 10.",
                    "Rehash credentials with bcrypt cost >= 10 (12+ recommended) or Argon2id; avoid hardcoded hashes.",
                    evidence={"line": line_no, "rounds": rounds, "hash_redacted": True},
                    fp="Common in test fixtures; verify production seed configs do not copy test hashes.",
                )

        # 5. Argon2 variant and parameters
        m_a2 = ARGON2_RE.search(line)
        if m_a2:
            variant = m_a2.group(1).lower()
            win = _window_text(lines, idx, 8)
            if variant in ("argon2i", "argon2d"):
                add(
                    "PWHASH-ARGON2-VARIANT",
                    line_no,
                    f"Argon2 variant '{variant}' used instead of Argon2id",
                    "low",
                    "potential",
                    "CWE-916",
                    "OWASP recommends Argon2id as the hybrid variant balancing side-channel and GPU resistance.",
                    "Prefer Argon2id (Type.ID in argon2-cffi).",
                    evidence={"line": line_no, "variant": variant},
                )
            m_mem = ARGON2_MEM_RE.search(win)
            if m_mem:
                mem = _parse_int(m_mem.group(1))
                if mem is not None and mem < 19456:
                    add(
                        "PWHASH-ARGON2-LOW-MEMORY",
                        line_no,
                        f"Argon2 memory cost ({mem} KiB) below OWASP minimum (19456 KiB)",
                        "medium",
                        "potential",
                        "CWE-916",
                        "Low Argon2 memory settings weaken resistance to GPU/ASIC cracking.",
                        "Set Argon2id memory_cost >= 19456 KiB (19 MiB; 46-64 MiB recommended when feasible).",
                        evidence={"line": line_no, "memory_kib": mem, "minimum_kib": 19456},
                        fp="Confirm units are KiB (argon2-cffi uses KiB; some wrappers use bytes or MiB).",
                    )
            m_time = ARGON2_TIME_RE.search(win)
            if m_time:
                tc = _parse_int(m_time.group(1))
                if tc is not None and tc < 2:
                    add(
                        "PWHASH-ARGON2-LOW-TIME",
                        line_no,
                        f"Argon2 time cost ({tc}) below OWASP minimum (2)",
                        "medium",
                        "potential",
                        "CWE-916",
                        "Argon2 iteration count below 2 weakens OWASP recommended parameters (m=19MiB, t=2, p=1).",
                        "Set time_cost >= 2 (or t=3 with 12 MiB+ / t=2 with 19 MiB+).",
                        evidence={"line": line_no, "time_cost": tc, "minimum": 2},
                    )
            m_par = ARGON2_PAR_RE.search(win)
            if m_par:
                pc = _parse_int(m_par.group(1))
                if pc is not None and pc < 1:
                    add(
                        "PWHASH-ARGON2-INVALID-PARALLELISM",
                        line_no,
                        f"Argon2 parallelism ({pc}) invalid",
                        "medium",
                        "potential",
                        "CWE-916",
                        "Argon2 parallelism must be at least 1.",
                        "Set parallelism >= 1 matching target server CPU budget.",
                        evidence={"line": line_no, "parallelism": pc},
                    )

        # 6. PBKDF2 iterations & PRF
        if PBKDF2_RE.search(line):
            win = _window_text(lines, idx, 8)
            if not PW_CONTEXT_RE.search(win) and "pbkdf2passwordhasher" not in low and "pbkdf2" not in low:
                continue
            alg_m = PBKDF2_ALG_RE.search(win)
            alg_norm = alg_m.group(1).lower().replace("-", "") if alg_m else "sha256"
            if alg_norm == "sha1":
                add(
                    "PWHASH-PBKDF2-SHA1",
                    line_no,
                    "PBKDF2 configured with SHA-1 PRF",
                    "low",
                    "potential",
                    "CWE-328",
                    "SHA-1 is legacy; OWASP recommends HMAC-SHA256 or HMAC-SHA512 for PBKDF2.",
                    "Migrate PBKDF2 to HMAC-SHA256 (>= 600,000 iterations) or Argon2id.",
                    evidence={"line": line_no, "prf": "sha1"},
                )
            iter_m = PBKDF2_ITER_RE.search(win)
            if iter_m:
                iters = _parse_int(next((g for g in iter_m.groups() if g), None))
                minimum = PBKDF2_MINIMUMS.get(alg_norm, 600_000)
                if iters is not None and iters < minimum:
                    add(
                        "PWHASH-PBKDF2-LOW-ITERATIONS",
                        line_no,
                        f"PBKDF2-{alg_norm.upper()} iterations ({iters:,}) below OWASP minimum ({minimum:,})",
                        "high" if iters < minimum // 6 else "medium",
                        "potential",
                        "CWE-916",
                        f"Configured iteration count {iters:,} is lower than OWASP guidance of {minimum:,} for PBKDF2-HMAC-{alg_norm.upper()}.",
                        f"Raise iterations to >= {minimum:,} or migrate to Argon2id.",
                        evidence={"line": line_no, "prf": alg_norm, "iterations": iters, "minimum": minimum},
                        fp="Non-password key derivation (e.g., short-lived ephemeral keys) may intentionally use lower counts.",
                    )

        # 7. scrypt parameters
        if SCRYPT_RE.search(line):
            win = _window_text(lines, idx, 8)
            m_n = SCRYPT_N_RE.search(win)
            if m_n:
                if m_n.group(2):
                    n_val = 2 ** int(m_n.group(2))
                elif m_n.group(3):
                    n_val = 1 << int(m_n.group(3))
                else:
                    n_val = _parse_int(m_n.group(4))
                r_m = SCRYPT_R_RE.search(win)
                p_m = SCRYPT_P_RE.search(win)
                r_val = _parse_int(r_m.group(1)) if r_m else 8
                p_val = _parse_int(p_m.group(1)) if p_m else 1
                if n_val is not None and (n_val < 16384 or (n_val == 16384 and (r_val or 8) < 8) or (n_val & (n_val - 1)) != 0):
                    add(
                        "PWHASH-SCRYPT-WEAK-PARAMS",
                        line_no,
                        f"scrypt parameters (N={n_val}, r={r_val}, p={p_val}) below OWASP baseline",
                        "medium",
                        "potential",
                        "CWE-916",
                        "OWASP recommends scrypt with N=2^15..2^17 (r=8, p=1) and power-of-two N.",
                        "Increase scrypt N to at least 32768 (or 16384 with r=8, p=1+) and verify N is a power of 2.",
                        evidence={"line": line_no, "N": n_val, "r": r_val, "p": p_val, "log2_N": round(math.log2(n_val), 2) if n_val > 0 else None},
                    )

        # 8. Static hardcoded salt (never echo salt value)
        if STATIC_SALT_RE.search(line):
            nearby = _window_text(lines, max(0, idx - 2), 6)
            if PW_CONTEXT_RE.search(nearby) or re.search(r"pbkdf2|scrypt|argon|bcrypt|hash", nearby, re.I):
                add(
                    "PWHASH-STATIC-SALT",
                    line_no,
                    "Possible hardcoded/static password salt",
                    "high",
                    "potential",
                    "CWE-760",
                    "A static salt allows identical passwords to share identical hashes and enables precomputation attacks.",
                    "Generate a unique cryptographically random per-password salt (at least 16 bytes) stored with the hash.",
                    evidence={"line": line_no, "salt_redacted": True},
                    fp="Confirm this is not a deterministic test fixture or HKDF domain-separation label.",
                )

    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    skipped_large = 0
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(text, rel, is_test=_is_test_path(fpath)))
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "files_scanned": len(files) - skipped_large,
            "skipped_large_files": skipped_large,
            "values_redacted": True,
        },
        limitations=[
            "Static heuristic scan cannot confirm runtime framework defaults or dynamic env overrides.",
            "Argon2 memory checks assume KiB units per argon2-cffi and OWASP Cheat Sheet conventions.",
        ],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit password hashing configs and code against OWASP minimums.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
