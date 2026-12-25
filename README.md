# SENTINEL-X Toolkit

SENTINEL-X is a defensive, stdlib-first Python security toolkit designed for authorized security assessments, configuration auditing, API/source review, vulnerability intelligence triage, and local security labs.

## Authorization & Safety Boundaries

- **Passive/offline by default.** Active network checks require **both** a central scope policy (`--scope`) matching the exact target **and** explicit operator confirmation (`--confirm-authorized`).
- Listing a domain or IP in a config file does **not** establish authorization.
- Redirects to external hosts are disabled by default so checks never expand beyond approved scope.
- Only low-impact, read-only methods (`GET`, `HEAD`, `OPTIONS`) are allowed by `sentinelx_core.http_safe.safe_fetch`.
- Secrets, raw cookies, and JWT payload values are redacted in tool output.
- No destructive actions, DoS testing, credential stuffing, password spraying, or exploit payload generation are included.

## Repository Layout

- `sentinelx_core/` — Shared stdlib-only core library (`scope.py`, `cli.py`, `http_safe.py`).
- `scripts/` — Independent, standalone Python security scripts organized into 11 categories (target: 205 distinct scripts; see [INVENTORY.md](INVENTORY.md)).
- `tests/` — Unit tests for `sentinelx_core` and every implemented script.
- `examples/scope.example.json` — Example central scope policy template.
- `RESEARCH.md` — Authoritative standards and API documentation referenced during development.
- `INVENTORY.md` — Full 205-script catalog with live implementation and verification status.

## Installation

Core scripts require **Python 3.11+** with zero mandatory runtime dependencies.

Optional packages for extra formats and running tests:

```bash
python3 -m pip install pytest PyYAML cryptography
```

## Quick Usage Examples

```bash
# Validate a central scope policy and check a candidate URL
python3 scripts/11_utilities/scope_policy_validator.py \
  --scope examples/scope.example.json \
  --check-url https://app.example.test/api/v1/health \
  --check-category http_headers --format json

# Audit HTTP response headers offline
python3 scripts/02_http_web/security_headers_auditor.py --input headers.json --format json

# Analyze a Content-Security-Policy header
python3 scripts/02_http_web/csp_policy_analyzer.py \
  --policy "default-src 'self'; script-src 'self' 'unsafe-inline'" --format json

# Audit an OpenAPI 3.x / Swagger 2.0 specification
python3 scripts/04_api_openapi/openapi_security_auditor.py --spec openapi.json --format json

# Scan source code for hardcoded secret patterns (redacted output)
python3 scripts/08_source_deps_secrets/secret_pattern_scanner.py --input ./src --format json

# Deduplicate findings across JSON/SARIF reports, then enrich with CWE & risk priority
python3 scripts/09_validation_evidence/finding_deduplicator.py --input r1.json r2.sarif --format json --output deduped.json
python3 scripts/10_intel_cwe_risk/cwe_risk_prioritizer.py --input deduped.json --exposure internet --format json

# Pipeline: convert Burp XML issues + static audits into one redacted triage bundle (CI/AI-assistant ready)
python3 scripts/13_web_api_elite/burp_issue_to_sentinelx_converter.py --input burp_issues.xml --format json --output burp.json
python3 scripts/13_web_api_elite/agent_triage_bundle_builder.py --input burp.json sast.json --min-severity medium --format json --output triage_bundle.json

# One-command offline defensive audit across local source, OpenAPI, HAR, and Burp XML exports
python3 scripts/13_web_api_elite/webapp_pentest_project_orchestrator.py   --source ./my-webapp --openapi openapi.json --burp-issues burp_issues.xml --har session.har   --out-dir ./audit_out --format json
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Completed cleanly (or findings reported without `--fail-on-findings`). |
| `1` | Non-info findings reported (when `--fail-on-findings` is passed). |
| `2` | Invalid CLI input, malformed file, or invalid scope policy. |
| `3` | Scope violation or missing `--confirm-authorized` for active checks. |
| `4` | Runtime, I/O, or network error. |

## Running Tests

```bash
python3 -m compileall -q sentinelx_core scripts tests
python3 -m pytest -v
```

## Current Status

- Focus shifted strictly to **Web App, API, Auth/Session, JS/Frontend, Source/SAST, and Mobile Application Security (Android & iOS)** — remaining cloud/IaC scripts are deferred (`Not Applicable`).
- **Batch 1 (15 scripts):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`76dab89`).
- **Batch 2 (15 scripts):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`434f46c`).
- **Batch 3 (15 scripts):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`32af879`).
- **Batch 4 (15 scripts):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`884c464`).
- **Batch 5 (15 scripts):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`1ca7313`).
- **Batch 6 (15 scripts — 7 Mobile + 8 Web/API):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`e967f51`).
- **Batch 7 (15 scripts — 8 Mobile + 7 Web/Auth/JS):** Completes **15/15 Mobile (Android & iOS)** scripts; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`e327308`).
- **Batch 8 (15 scripts — 2 Recon + 2 HTTP + 4 API + 2 Auth + 3 JS + 2 SAST):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`39c6561`).
- **Batch 9 (15 scripts — 2 Recon + 3 HTTP + 5 API + 2 Auth + 3 JS):** Tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`0ca6dae`).
- **Batch 10 (15 scripts — 4 HTTP + 5 API + 3 JS + 3 Auth):** Completes **HTTP (25/25)**, **API (25/25)**, and **JS (15/15)**; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`ae2bffa`).
- **Batch 11 (15 scripts — 4 Auth + 10 SAST/Deps + 1 Evidence):** Completes **Auth (20/20)** and **Source/Deps/Secrets (20/20)**; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`33c57d7`).
- **Batch 12 (15 scripts — 8 Recon + 6 Evidence + 1 Utility):** Completes **Passive Recon (20/20)** and **Validation & Evidence (15/15)**; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`8ff464a`).
- **Batch 13 (15 scripts — 9 Network/TLS + 6 Threat Intel/Risk):** Completes **Network & TLS (15/15)**; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`8087bd2`).
- **Batch 14 (14 scripts — 5 Threat Intel/Risk + 9 Utilities):** Completes **209 / 209** original active scripts; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`04a4b51`).
- **Batch 15 — SENTINEL-X Elite (15 scripts — `scripts/13_web_api_elite/`):** Burp Suite XML parser, A-vs-B authorized authz diff analyzer, WSTG-BUSL OpenAPI/HAR/FSM business-logic auditors, multi-tenant/BFLA AST checks, and static SSTI/NoSQL/LDAP/XPath/SSRF/LFI/cache-deception/proxy-desync hardening checks (strictly defensive/offline, zero exploit payloads); tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`0aba70c`, run `51783699568`).
- **Batch 16 — SENTINEL-X Elite Research-Driven (15 scripts — `scripts/13_web_api_elite/`):** Dual-entropy baseline secret auditor, Python AST web checks, password-reset/email-verification/session-fixation ATO auditors, static TOCTOU DB-locking review, client-side authz leak checks, GraphQL batching/alias config audit, OpenAPI stateful link checker, Burp Repeater diff normalizer & sitemap clusterer, webhook HMAC/CORS-bypass/JWT-code auditors, and zero-ML Hugging Face CWE patch diff analyzer; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`cf5dda1`, run `51799589174`).
- **Batch 17 — SENTINEL-X Elite Full-Stack, Authz & Triage Pipeline (15 scripts — `scripts/13_web_api_elite/`):** OAuth/OIDC code flow, multi-language ORM mass assignment, file-upload handlers, IDOR AST parameter binding, GraphQL resolver authz, WebSocket CSWSH/room authz, Next.js Server Actions, Express/Spring middleware ordering, SAML assertion consumer config, payment amount integrity, unkeyed cache-poisoning headers, auth route rate-limit coverage, CSP × DOM-XSS sink correlator, Burp XML `<issues>` converter, and redacted AI/CI-ready triage bundle builder; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`1a5035e`, run `51800465035`).
- **Batch 18 — SENTINEL-X Elite Enterprise AppSec, Reporting & Orchestrator (15 scripts — `scripts/13_web_api_elite/`):** Django/Flask/FastAPI config auditors, HAR API-key transport hygiene, Burp Target Scope JSON auditor, deterministic FIRST CVSS v3.1 calculator, report draft linter & secret-leak guard, scope-policy governance validator, template autoescape & ORM raw-SQL & open-redirect auditors, cookie-attribute regression diff, OpenAPI `securitySchemes` hygiene, multi-host header posture matrix, retest/closure checklist generator, and one-command offline project orchestrator (`triage_bundle.json`); tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`de11910`, run `51801113979`).
- **Batch 19 — SENTINEL-X Elite Multi-Language Backends, XXE, MFA & Federation (15 scripts — `scripts/13_web_api_elite/`):** Java/Spring, PHP/Laravel, Go (net/http/Gin/Echo), Ruby on Rails, and Node.js/Express backend auditors, multi-language XXE config checks, CRLF/header injection, `Content-Disposition` downloads, offline SaaS CNAME export review, Apollo Federation subgraph SDL, API pagination bounds, MFA/OTP/TOTP hygiene, password-change session revocation, HTTP TRACE/verb-tampering, and `postMessage` iframe-bridge checks; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`5ba0728`, run `51803573167`).
- **Batch 20 — SENTINEL-X Elite 300-Script Milestone (16 scripts — `scripts/13_web_api_elite/`):** JWT/JWK algorithm-confusion, GraphQL APQ/`csrfPrevention`, OpenAPI v1-vs-v2 regression diff, RFC 9112 raw-HTTP framing lint, CSRF × `SameSite` correlator, SPA token storage, `__Host-`/`__Secure-` cookie prefixes, coupon/referral & SaaS plan-gate logic, password hash/cost/logging, ASP.NET/.NET, Svelte/Angular DOM XSS, JS `.map` source-map exposure, HAR cache-deception & error-leak auditors, and `sentinelx_release_health_audit.py`; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`71c684e`, run `51804272689`).
- **Batch 21 — SENTINEL-X Elite Deep AppSec Auditors (15 scripts — `scripts/13_web_api_elite/`):** Proxy cache misconfigs, GraphQL subscriptions, OIDC/JWKS cache/skew, bulk-export/CSV injection, PDF/headless-browser SSRF/LFI, ImageMagick/SVG/Pillow/sharp, SMTP header injection, Markdown XSS, DNS-rebinding/string-only SSRF guards, security-regex/ReDoS, Node prototype pollution, GraphQL error formatting, Nginx off-by-slash `alias` traversal, multi-tenant Redis cache keys, and redacted HAR BOLA/IDOR review queue builder; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`ebf9522`, run `51806568855`).
- **Batch 22 — SENTINEL-X Elite Surface Modeling, SOAP/WSDL & WordPress (15 original scripts — `scripts/13_web_api_elite/`):** Original offline web attack-surface modeler, SOAP/WSDL auditor, WordPress `wp-config.php`/plugin checks, JVM SpEL/OGNL/EL/Groovy, Redis/CouchDB NoSQL, JSP/Tomcat `web.xml`/include traversal, signed-link HMAC redirects, Host-header routing, PHP LFI/RFI wrappers, SPA privileged route extractor, multi-language XPath 1.0, safe minified-JS formatter/context analyzer, offline exposure log auditor, and REST+GraphQL+SOAP inventory unifier; tested locally and verified in GitHub Actions CI across Python 3.11–3.13 (`7bb5955`, run `51807209120`).
- **Batch 23 — SENTINEL-X Elite Modern Stacks, BaaS & Detection Engineering (15 scripts — `scripts/13_web_api_elite/`):** WAF/access-log anomaly reviewer (IP-hashed), Sigma-style YAML rule validator, gRPC/tRPC/Supabase-RLS/Firebase/Hasura/Keycloak-OIDC, Electron/Tauri webviews, Stripe/Razorpay webhooks, Caddy/Traefik proxies, HAR rate-limit headers, OpenAPI webhook SSRF hygiene, and 10-domain defensive control scorecard. Tested locally (`15 passed`, zero warnings, `compileall`, CLI `--help`); total **345 Tested / 0 Planned / 11 Not Applicable (cloud deferred)** (see [INVENTORY.md](INVENTORY.md)).
