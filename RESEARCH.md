# Security Research & References

All scripts in SENTINEL-X are original Python implementations informed by the following verified public standards, guidelines, and specifications. No external repositories were copied.

## OWASP Standards & Guidance

- **OWASP API Security Top 10 (2023):** https://api-security.owasp.org/editions/2023/en/00-table-of-contents/
  - Used for `openapi_security_auditor.py` (API1, API2, API3, API4, API5, API8, API9 hygiene checks).
- **OWASP HTTP Headers Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
  - Used for `security_headers_auditor.py` and `csp_policy_analyzer.py`.
- **OWASP Secure Headers Project:** https://owasp.org/www-project-secure-headers/ (GitHub: https://github.com/OWASP/secure-headers-project)
- **OWASP Web Security Testing Guide (WSTG):** https://wstg.owasp.org/ (GitHub: https://github.com/OWASP/wstg)
- **OWASP Application Security Verification Standard (ASVS):** https://asvs.owasp.org/ (GitHub: https://github.com/OWASP/ASVS)
- **OWASP Authentication Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- **OWASP Session Management Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- **OWASP CSRF Prevention Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- **OWASP CORS Security Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html
- **OWASP JSON Web Token Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html
- **OWASP GraphQL Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html

## PortSwigger Web Security Academy

- **CORS:** https://portswigger.net/web-security/cors
- **CSRF:** https://portswigger.net/web-security/csrf
- **JWT:** https://portswigger.net/web-security/jwt
- **GraphQL:** https://portswigger.net/web-security/graphql
- **API Testing:** https://portswigger.net/web-security/api-testing

## Weakness, Vulnerability & Exchange Standards

- **MITRE CWE Downloads:** https://cwe.mitre.org/data/downloads.html
  - Used for offline CWE mapping and MITRE reference URLs in `cwe_risk_prioritizer.py`.
- **MITRE CAPEC Downloads:** https://capec.mitre.org/downloads/index.html
- **NIST NVD API v2 Documentation:** https://nvd.nist.gov/developers/vulnerabilities (Base URL: `https://services.nvd.nist.gov/rest/json/cves/2.0`)
- **OSV.dev API v1 Documentation:** https://google.github.io/osv.dev/api/
  - Used for offline OSV `/v1/querybatch` payload generation in `dependency_manifest_auditor.py`.
- **CISA Known Exploited Vulnerabilities (KEV) Catalog:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - JSON feed: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  - Supported as offline input in `cwe_risk_prioritizer.py`.
- **SARIF v2.1.0 Specification (OASIS):** https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
  - Supported for report ingestion in `finding_deduplicator.py`.

## Dependencies & Licenses

| Component | Requirement | Notes |
|---|---|---|
| Python standard library (3.11+) | Required | Used for `sentinelx_core` and almost all scripts (`argparse`, `ipaddress`, `ssl`, `urllib`, `tomllib`, `hashlib`, `json`, `csv`, `re`). |
| `PyYAML` | Optional | Enables YAML OpenAPI parsing in `openapi_security_auditor.py` (MIT license). |
| `cryptography` | Optional | Enables rich X.509 PEM/DER certificate parsing in `tls_cert_inspector.py` (Apache-2.0 / BSD). |
| `pytest` | Dev / CI | Unit test execution (MIT license). |

No Hugging Face models are included in Batch 1 because deterministic rule-based and parser-based analysis delivers higher precision, zero extra dependencies, and fully offline operation.

## Additional Web/API Elite References (Batch 15)

- PortSwigger Web Security Academy — Web Cache Deception: https://portswigger.net/web-security/web-cache-deception
- OWASP Web Security Testing Guide — Business Logic Testing (`WSTG-BUSL-01` through `WSTG-BUSL-09`): https://owasp.org/www-project-web-security-testing-guide/

## Live-Verified GitHub AppSec Repository Research (Batch 16 — 2026-12-25)

All entries below were checked live via the GitHub CLI (`gh repo view` and `gh api repos/<owner>/<repo>/license`) on 2026-12-25. No code was copied from any repository; all SENTINEL-X scripts are original implementations.

| Repository | Stars | Primary Lang | SPDX License | Last Push | URL |
|---|---:|---|---|---|---|
| `projectdiscovery/nuclei` | 34,017 | Go | `MIT` | 2026-12-24 | https://github.com/projectdiscovery/nuclei |
| `trufflesecurity/trufflehog` | 30,338 | Go | `AGPL-3.0` | 2026-12-24 | https://github.com/trufflesecurity/trufflehog |
| `MobSF/Mobile-Security-Framework-MobSF` | 22,597 | Python | `GPL-3.0` | 2026-12-23 | https://github.com/MobSF/Mobile-Security-Framework-MobSF |
| `semgrep/semgrep` | 18,497 | C | `LGPL-2.1` | 2026-12-25 | https://github.com/semgrep/semgrep |
| `zaproxy/zaproxy` | 16,571 | Java | `Apache-2.0` | 2026-12-23 | https://github.com/zaproxy/zaproxy |
| `OWASP/mastg` | 13,423 | Python | `CC-BY-SA-4.0` | 2026-12-21 | https://github.com/OWASP/mastg |
| `OWASP/wstg` | 10,747 | CSS | `CC-BY-SA-4.0` | 2026-12-25 | https://github.com/OWASP/wstg |
| `PyCQA/bandit` | 8,447 | Python | `Apache-2.0` | 2026-12-13 | https://github.com/PyCQA/bandit |
| `ticarpi/jwt_tool` | 6,858 | Python | `GPL-3.0` | 2025-05-01 | https://github.com/ticarpi/jwt_tool |
| `s0md3v/Arjun` | 6,486 | Python | `AGPL-3.0` | 2025-02-20 | https://github.com/s0md3v/Arjun |
| `Yelp/detect-secrets` | 4,700 | Python | `Apache-2.0` | 2026-04-02 | https://github.com/Yelp/detect-secrets |
| `GerbenJavado/LinkFinder` | 4,490 | Python | `MIT` | 2024-04-13 | https://github.com/GerbenJavado/LinkFinder |
| `schemathesis/schemathesis` | 3,936 | Python | `MIT` | 2026-12-25 | https://github.com/schemathesis/schemathesis |
| `OWASP/API-Security` | 2,439 | Dockerfile | `NOASSERTION` | 2026-09-22 | https://github.com/OWASP/API-Security |
| `doyensec/inql` | 1,830 | Kotlin | `Apache-2.0` | 2026-12-12 | https://github.com/doyensec/inql |
| `pypa/pip-audit` | 1,435 | Python | `Apache-2.0` | 2026-12-23 | https://github.com/pypa/pip-audit |
| `dlint-py/dlint` | 178 | Python | `BSD-3-Clause` | 2026-10-20 | https://github.com/dlint-py/dlint |

Design inspirations (original code only):
- `Yelp/detect-secrets` (`Apache-2.0`) -> `dual_entropy_secret_baseline_auditor.py` (separate Base64/Hex entropy thresholds, keyword detector, inline allowlists, redacted baseline).
- `PyCQA/bandit` (`Apache-2.0`) -> `python_security_assert_and_cookie_ast.py` (web-handler `assert`, silent `except: pass`, `mark_safe` XSS, `0.0.0.0`).
- `doyensec/inql` (`Apache-2.0`) -> `graphql_batching_alias_policy_auditor.py` (defensive server-config audit for batching, introspection, playground, depth/alias limits).
- `schemathesis/schemathesis` (`MIT`) -> `openapi_stateful_link_security_checker.py` (offline CRUD auth skew and OpenAPI 3.x `links.operationId` validation).
- `ticarpi/jwt_tool` (`GPL-3.0`) -> `jwt_verification_code_auditor.py` (purely defensive source-code audit; zero forging/cracking).

## Hugging Face Security Datasets & Models Surveyed (Zero ML Dependencies Added)

- Datasets reviewed:
  - `CIRCL/vulnerability-cwe-patch` — https://huggingface.co/datasets/CIRCL/vulnerability-cwe-patch (fields `id`, `description`, `cwe`, `patches: [{url, patch_text_b64}]`; check dataset card for license before redistributing data). Supported **offline** via stdlib `hf_cwe_patch_diff_analyzer.py`.
  - `ayshajavd/code-security-vulnerability-dataset`
  - `CyberNative/Code_Vulnerability_Security_DPO`
  - `SecCoderX/SecCoderX_Reasoning_Vulnerability_Detection_SFT_Cold_Start_Dataset`
  - `AlicanKiraz0/All-CVE-Records-Training-Dataset`
- Models reviewed (not bundled to avoid heavy `torch`/`transformers` dependencies and non-deterministic false positives):
  - `mahdin70/CodeBERT-VulnCWE`
  - `mahdin70/codebert-devign-code-vulnerability-detector`
  - `mahdin70/unixcoder-code-vulnerability-detector`
  - `mrm8488/codebert-base-finetuned-detect-insecure-code`
  - `masterputin/EfficientCodeBERT`

## Live-Verified `armourinfosec` Organization Review (Batch 22 — 2026-12-25)

Checked live via `gh repo list armourinfosec` and `gh api repos/armourinfosec/surfacemap/license` on 2026-12-25.
**Zero code was copied from any repository** — `armourinfosec/surfacemap` has **no license file (HTTP 404 / unlicensed)**, and the `nexa*` / study repos are training ranges/notes (not copied). All Batch 22 scripts are 100% original defensive offline Python implementations targeting the web/API vulnerability classes highlighted across those catalogs.

| Repository | Stars | Primary Lang | GitHub SPDX | Last Push | Relevance |
|---|---:|---|---|---|---|
| `armourinfosec/Secure-PHP-Development` | 76 | N/A (notes) | `NONE` (README notes CC BY 4.0) | 2026-07-23 | PHP LFI/SQLi/XSS hardening themes |
| `armourinfosec/Secure-WordPress-Administration` | 71 | N/A (notes) | `NONE` (README notes CC BY 4.0) | 2026-07-24 | WordPress config/plugin auditing |
| `armourinfosec/Offensive-Web-Application-Security` | 39 | N/A (notes) | `NONE` | 2026-08-30 | OWASP WSTG web AppSec taxonomy |
| `armourinfosec/surfacemap` | 19 | Python | `NONE` (no license file — **no code copied**) | 2026-09-16 | Conceptual model-before-testing offline workflow |
| `armourinfosec/nexaflow-code-injection-range` | 13 | Python | `NONE` | 2026-12-24 | SpEL / SSTI / multi-protocol API coverage |
| `armourinfosec/nexamart2-nosqli-range` | 12 | JavaScript | `NONE` | 2026-12-24 | Redis / CouchDB / MongoDB NoSQL coverage |
| `armourinfosec/nexacorp-xpath-injection-range` | 8 | Python | `NONE` | 2026-12-24 | XPath 1.0 multi-engine coverage |
| `armourinfosec/nexapress-file-inclusion-range` | 1 | PHP | `NONE` | 2026-12-24 | PHP / Node / JSP Tomcat inclusion coverage |
| `armourinfosec/nexapass-open-redirect-range` | 1 | Python | `NONE` | 2026-12-24 | Signed-link / redirect integrity coverage |
| `armourinfosec/nexacloud-host-header-range` | 1 | Python | `NONE` | 2026-12-24 | Host-header proxy routing (HAProxy/Varnish/Nginx) |

Non-web repositories (wireless, Windows/Linux infrastructure & privesc, file-transfer) were intentionally skipped per SENTINEL-X's strict Web App & API focus.
