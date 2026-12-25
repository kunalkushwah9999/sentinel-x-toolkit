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
