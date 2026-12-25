# SENTINEL-X Script Inventory (Active: 345 Web/App/API/Mobile/Elite Scripts; 11 Cloud Deferred)

Status definitions: `Planned` | `Implemented` | `Tested` | `Needs Fix` | `Not Applicable`.

> A script is marked `Tested` **only** after its unit tests, syntax/import checks, and CLI checks actually pass.

## Summary

| Category | Directory | Target | Tested | Implemented | Planned | N/A |
|---|---|---:|---:|---:|---:|---:|
| Passive Reconnaissance and Asset Analysis | `scripts/01_passive_recon/` | 20 | 20 | 0 | 0 | 0 |
| HTTP and Web Security Checks | `scripts/02_http_web/` | 25 | 25 | 0 | 0 | 0 |
| Network and TLS Security Analysis | `scripts/03_network_tls/` | 15 | 15 | 0 | 0 | 0 |
| API Security and OpenAPI Analysis | `scripts/04_api_openapi/` | 25 | 25 | 0 | 0 | 0 |
| Authentication and Session Security Analysis | `scripts/05_auth_session/` | 20 | 20 | 0 | 0 | 0 |
| JavaScript and Frontend Security Analysis | `scripts/06_js_frontend/` | 15 | 15 | 0 | 0 | 0 |
| Cloud and Infrastructure Configuration Auditing | `scripts/07_cloud_infra/` | 20 | 9 | 0 | 0 | 11 |
| Source Code, Dependency and Secret Analysis | `scripts/08_source_deps_secrets/` | 20 | 20 | 0 | 0 | 0 |
| Vulnerability Validation and Evidence Collection | `scripts/09_validation_evidence/` | 15 | 15 | 0 | 0 | 0 |
| Security Intelligence, CWE and Risk Analysis | `scripts/10_intel_cwe_risk/` | 15 | 15 | 0 | 0 | 0 |
| Original Python Security Utilities | `scripts/11_utilities/` | 15 | 15 | 0 | 0 | 0 |
| Mobile Application Security (Android & iOS) | `scripts/12_mobile_security/` | 15 | 15 | 0 | 0 | 0 |
| SENTINEL-X Elite — Web, API, Burp & Business Logic (Defensive) | `scripts/13_web_api_elite/` | 136 | 136 | 0 | 0 | 0 |
| **Total** | | **356** | **345** | **0** | **0** | **11** |

## 1. Passive Reconnaissance and Asset Analysis (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `asset_scope_inventory.py` | Offline | Normalize, deduplicate, and scope-classify asset inventories | Tested |
| 2 | `dns_zone_file_auditor.py` | Offline | Audit BIND/zone files for dangling CNAMEs, wildcard records, and TTL hygiene | Tested |
| 3 | `spf_record_analyzer.py` | Offline | Parse SPF TXT records for lookup limits, `+all`, and syntax issues | Tested |
| 4 | `dmarc_policy_analyzer.py` | Offline | Evaluate DMARC records for enforcement level, alignment, and reporting URIs | Tested |
| 5 | `dkim_selector_auditor.py` | Offline | Inspect exported DKIM public key records for key length and validity | Tested |
| 6 | `caa_record_checker.py` | Offline | Analyze exported CAA records against expected CA issuers | Tested |
| 7 | `ct_log_export_parser.py` | Offline | Deduplicate exported Certificate Transparency JSON into asset candidates | Tested |
| 8 | `subdomain_exposure_diff.py` | Offline | Diff two passive asset snapshots to highlight newly observed hostnames | Tested |
| 9 | `robots_txt_auditor.py` | Offline/Scoped | Parse `robots.txt` for sensitive path hints and crawl-policy hygiene | Tested |
| 10 | `sitemap_xml_inventory.py` | Offline/Scoped | Safely parse `sitemap.xml` (defused) to extract route inventory | Tested |
| 11 | `security_txt_validator.py` | Offline/Scoped | Validate RFC 9116 `security.txt` fields, expiry, and contact URIs | Tested |
| 12 | `asn_prefix_classifier.py` | Offline | Classify IP inventories against exported ASN/prefix CSV mappings | Tested |
| 13 | `whois_expiry_tracker.py` | Offline | Track domain expiry dates from exported WHOIS/RDAP JSON files | Tested |
| 14 | `reverse_dns_csv_mapper.py` | Offline | Correlate PTR/IP exports to identify stale or mismatched naming | Tested |
| 15 | `cloud_cname_pattern_mapper.py` | Offline | Identify cloud-service CNAME ownership patterns from DNS exports | Tested |
| 16 | `http_archive_asset_miner.py` | Offline | Extract unique hosts, origins, and routes from HAR files | Tested |
| 17 | `url_parameter_inventory.py` | Offline | Normalize and inventory unique query/path parameters from URL lists | Tested |
| 18 | `tech_fingerprint_log_analyzer.py` | Offline | Summarize Server/X-Powered-By banners from captured header logs | Tested |
| 19 | `asset_criticality_tagger.py` | Offline | Tag assets by tier, environment, and exposure using rule YAML/JSON | Tested |
| 20 | `scope_overlap_detector.py` | Offline | Detect overlaps and gaps across multiple assessment scope policies | Tested |

## 2. HTTP and Web Security Checks (25)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `security_headers_auditor.py` | Offline/Scoped | Audit HTTP security response headers against OWASP guidance | Tested |
| 2 | `csp_policy_analyzer.py` | Offline | Parse and score CSP directives, nonces/hashes, and broad wildcards | Tested |
| 3 | `cors_config_auditor.py` | Offline | Audit captured CORS request/response headers for risky policies | Tested |
| 4 | `hsts_preload_checker.py` | Offline | Validate HSTS header eligibility for browser preload lists | Tested |
| 5 | `cache_control_auditor.py` | Offline | Flag cacheable headers on authenticated/sensitive captured responses | Tested |
| 6 | `referrer_policy_auditor.py` | Offline | Evaluate Referrer-Policy strings across captured responses | Tested |
| 7 | `permissions_policy_auditor.py` | Offline | Audit Permissions-Policy feature allowlists for over-broad grants | Tested |
| 8 | `coop_coep_corp_auditor.py` | Offline | Check cross-origin isolation header combinations | Tested |
| 9 | `redirect_chain_auditor.py` | Offline/Scoped | Audit redirect hops for HTTP downgrades and cross-domain hops | Tested |
| 10 | `http_methods_policy_checker.py` | Offline | Review `Allow` / `Access-Control-Allow-Methods` exposures | Tested |
| 11 | `error_page_leak_detector.py` | Offline | Scan captured HTTP error bodies for stack traces and framework paths | Tested |
| 12 | `verbose_banner_auditor.py` | Offline | Inventory version-leaking HTTP headers across multi-endpoint captures | Tested |
| 13 | `content_type_consistency_checker.py` | Offline | Flag JSON/HTML responses missing charset or mismatched MIME headers | Tested |
| 14 | `sri_integrity_auditor.py` | Offline | Check HTML pages for external `<script>`/`<link>` tags missing SRI hashes | Tested |
| 15 | `html_form_security_auditor.py` | Offline | Audit HTML forms for HTTPS action, autocomplete, and CSRF token hints | Tested |
| 16 | `mixed_content_detector.py` | Offline | Detect `http://` subresource references in HTTPS HTML captures | Tested |
| 17 | `iframe_sandbox_auditor.py` | Offline | Review `<iframe>` tags for missing or unsafe `sandbox` attributes | Tested |
| 18 | `clickjacking_defense_checker.py` | Offline | Compare `X-Frame-Options` vs CSP `frame-ancestors` conflicts | Tested |
| 19 | `http_header_injection_sanitizer_check.py` | Offline | Check exported header configs for CRLF/unsafe dynamic formatting patterns | Tested |
| 20 | `open_redirect_config_auditor.py` | Offline | Analyze redirect allowlists and route configs for suffix/prefix pitfalls | Tested |
| 21 | `vhost_header_diff_analyzer.py` | Offline | Compare response metadata across captured host-header fixtures | Tested |
| 22 | `well_known_config_auditor.py` | Offline | Audit captured `/.well-known/` files (change-password, security.txt, apple/android links) | Tested |
| 23 | `nginx_header_baseline_checker.py` | Offline | Verify Nginx configs set recommended response headers consistently | Tested |
| 24 | `apache_header_baseline_checker.py` | Offline | Verify Apache `.conf`/`.htaccess` header and directory-listing settings | Tested |
| 25 | `header_drift_comparator.py` | Offline | Diff response header baselines between staging and production exports | Tested |

## 3. Network and TLS Security Analysis (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `tls_cert_inspector.py` | Offline/Scoped | Inspect X.509 PEM/DER certs or scoped TLS peers for expiry, SAN, key size | Tested |
| 2 | `tls_protocol_version_auditor.py` | Offline/Scoped | Check negotiated TLS versions against TLS 1.2/1.3 baselines | Tested |
| 3 | `cipher_suite_policy_checker.py` | Offline | Grade cipher suite lists (TLS config or scan exports) for weak ciphers | Tested |
| 4 | `cert_chain_validator.py` | Offline | Verify local PEM certificate chain ordering and issuer/subject links | Tested |
| 5 | `cert_expiry_calendar.py` | Offline | Generate renewal timelines from a directory of PEM certs or exports | Tested |
| 6 | `openssl_config_auditor.py` | Offline | Review OpenSSL/TLS config snippets for deprecated protocols/curves | Tested |
| 7 | `ssh_config_hardener.py` | Offline | Audit `sshd_config` against password auth, root login, and cipher baselines | Tested |
| 8 | `ssh_key_metadata_auditor.py` | Offline | Check SSH public key files for weak types/lengths (RSA<2048, DSA) | Tested |
| 9 | `port_inventory_diff.py` | Offline | Compare exported service/port inventories to flag newly exposed ports | Tested |
| 10 | `firewall_rule_auditor.py` | Offline | Flag overly permissive `0.0.0.0/0` / `::/0` ingress rules in JSON/CSV exports | Tested |
| 11 | `nmap_xml_defensive_parser.py` | Offline | Safely parse Nmap XML (defused) into normalized exposed-service reports | Tested |
| 12 | `tls_san_coverage_checker.py` | Offline | Verify exported asset hostnames are covered by certificate SAN inventories | Tested |
| 13 | `mtls_config_auditor.py` | Offline | Check reverse-proxy mTLS snippets for client-cert verification gaps | Tested |
| 14 | `alpn_h2_policy_checker.py` | Offline | Review ALPN/HTTP2 config exports and compatibility settings | Tested |
| 15 | `pcap_metadata_summarizer.py` | Offline | Summarize TLS SNI/port metadata from exported packet summary JSON/CSV | Tested |

## 4. API Security and OpenAPI Analysis (25)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `openapi_security_auditor.py` | Offline | Audit OpenAPI 3.x / Swagger 2.0 specs for OWASP API Top 10 hygiene | Tested |
| 2 | `openapi_bola_surface_mapper.py` | Offline | Inventory object-ID parameters and ownership-boundary review points | Tested |
| 3 | `openapi_mass_assignment_checker.py` | Offline | Flag writable sensitive properties in POST/PUT/PATCH request schemas | Tested |
| 4 | `openapi_excessive_data_checker.py` | Offline | Detect broad response DTOs and PII-like fields across OpenAPI ops | Tested |
| 5 | `openapi_rate_limit_coverage.py` | Offline | Report endpoints missing 429 responses and rate-limit headers | Tested |
| 6 | `openapi_schema_strictness_linter.py` | Offline | Check maxLength, pattern, enum, format, and additionalProperties bounds | Tested |
| 7 | `openapi_spec_diff_security.py` | Offline | Diff two OpenAPI versions to catch auth removals and new unauth routes | Tested |
| 8 | `openapi_version_sprawl_detector.py` | Offline | Identify parallel v1/v2/beta routes and shadow-API indicators | Tested |
| 9 | `openapi_auth_matrix_exporter.py` | Offline | Export route-to-OAuth-scope/role matrix for access-control review | Tested |
| 10 | `openapi_pagination_bounds_checker.py` | Offline | Flag collection endpoints lacking limit/page bounds (API4) | Tested |
| 11 | `openapi_webhook_security_checker.py` | Offline | Review OpenAPI webhook definitions for signature header declarations | Tested |
| 12 | `openapi_file_upload_checker.py` | Offline | Flag multipart upload endpoints missing MIME/size constraints | Tested |
| 13 | `graphql_sdl_security_linter.py` | Offline | Audit GraphQL `.graphql` SDL files for auth directives and sensitive fields | Tested |
| 14 | `graphql_introspection_json_auditor.py` | Offline | Analyze exported introspection JSON for overly exposed mutations/fields | Tested |
| 15 | `graphql_query_complexity_analyzer.py` | Offline | Measure nesting depth, aliases, and batch risk on sample GraphQL queries | Tested |
| 16 | `grpc_proto_security_linter.py` | Offline | Inspect `.proto` definitions for sensitive fields, reflection hints, and validation | Tested |
| 17 | `postman_collection_auditor.py` | Offline | Audit Postman collections for hardcoded tokens, HTTP URLs, and auth hygiene | Tested |
| 18 | `har_api_inventory_builder.py` | Offline | Extract REST endpoints, methods, status codes, and headers from HAR files | Tested |
| 19 | `har_sensitive_data_detector.py` | Offline | Detect redacted PII/token exposure patterns in captured HAR responses | Tested |
| 20 | `api_gateway_route_auditor.py` | Offline | Audit exported Kong/Envoy/API Gateway route JSON for missing auth/TLS | Tested |
| 21 | `api_cors_preflight_matrix.py` | Offline | Build per-route CORS matrix from captured OPTIONS responses | Tested |
| 22 | `api_error_schema_auditor.py` | Offline | Check error response schemas for stack-trace or internal-field leaks | Tested |
| 23 | `api_id_entropy_checker.py` | Offline | Classify sample object IDs as sequential integers vs UUIDv4/opaque tokens | Tested |
| 24 | `api_ssrf_url_param_auditor.py` | Offline | Flag OpenAPI URL/callback/webhook parameters needing egress allowlists | Tested |
| 25 | `api_deprecation_sunset_checker.py` | Offline | Check `Sunset`/`Deprecation` header coverage across OpenAPI/HAR data | Tested |

## 5. Authentication and Session Security Analysis (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `cookie_security_auditor.py` | Offline/Scoped | Audit `Set-Cookie` headers for Secure, HttpOnly, SameSite, prefixes | Tested |
| 2 | `jwt_structure_auditor.py` | Offline | Audit JWT headers/claims offline without cracking or forging | Tested |
| 3 | `jwks_key_policy_auditor.py` | Offline | Audit JWKS JSON files for weak keys, missing `kid`, or unsafe `use`/`alg` | Tested |
| 4 | `oidc_discovery_auditor.py` | Offline/Scoped | Audit `.well-known/openid-configuration` for PKCE, HTTP URLs, weak algs | Tested |
| 5 | `oauth_flow_config_auditor.py` | Offline | Flag implicit/ROPC grant types, wildcard redirect URIs, and missing PKCE | Tested |
| 6 | `oauth_redirect_uri_validator.py` | Offline | Inspect redirect URI allowlists for wildcards, HTTP, or open schemes | Tested |
| 7 | `saml_metadata_auditor.py` | Offline | Safely parse SAML metadata XML (defused) for expiry, SHA-1, HTTP ACS | Tested |
| 8 | `password_policy_auditor.py` | Offline | Evaluate password policy configs against NIST SP 800-63B / OWASP baselines | Tested |
| 9 | `password_hash_config_checker.py` | Offline | Review Argon2/bcrypt/scrypt/PBKDF2 parameters in configs/code | Tested |
| 10 | `session_config_auditor.py` | Offline | Audit framework session settings (Django/Flask/Express/Spring JSON/env) | Tested |
| 11 | `mfa_policy_config_checker.py` | Offline | Check IAM/auth JSON exports for MFA enforcement gaps | Tested |
| 12 | `csrf_middleware_config_auditor.py` | Offline | Audit framework configs for disabled CSRF checks or exempt routes | Tested |
| 13 | `token_ttl_policy_checker.py` | Offline | Check access/refresh token TTL values across auth configuration exports | Tested |
| 14 | `api_key_lifecycle_auditor.py` | Offline | Audit API key inventory CSV/JSON for stale, unscoped, or unrotated keys | Tested |
| 15 | `rbac_policy_matrix_auditor.py` | Offline | Analyze RBAC role-permission JSON for overly broad wildcard grants | Tested |
| 16 | `abac_condition_linter.py` | Offline | Check ABAC/policy JSON conditions for fail-open defaults | Tested |
| 17 | `auth_log_anomaly_summarizer.py` | Offline | Summarize failed-login/lockout telemetry from auth logs (defensive review) | Tested |
| 18 | `passkey_webauthn_config_auditor.py` | Offline | Review WebAuthn RP config JSON for origin/RP ID/userVerification rules | Tested |
| 19 | `basic_auth_usage_detector.py` | Offline | Detect Basic auth configurations in proxy/OpenAPI/code exports | Tested |
| 20 | `logout_revocation_contract_checker.py` | Offline | Review OpenAPI/spec contracts for token revocation and logout endpoints | Tested |

## 6. JavaScript and Frontend Security Analysis (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `js_endpoint_extractor.py` | Offline | Extract and classify API, GraphQL, WebSocket, and auth endpoints from JS/HTML | Tested |
| 2 | `js_dangerous_sink_scanner.py` | Offline | Statically detect DOM sinks (`innerHTML`, `eval`, `document.write`) with context | Tested |
| 3 | `js_postmessage_auditor.py` | Offline | Flag `postMessage` listeners missing origin checks and wildcard senders | Tested |
| 4 | `js_sourcemap_exposure_checker.py` | Offline | Inspect `.map` files and `sourceMappingURL` directives in build output | Tested |
| 5 | `js_storage_usage_auditor.py` | Offline | Flag sensitive key names stored in `localStorage`/`sessionStorage` | Tested |
| 6 | `js_third_party_inventory.py` | Offline | Inventory third-party scripts and CDN dependencies from HTML/JS builds | Tested |
| 7 | `js_secret_config_checker.py` | Offline | Detect client-side env vars (`VITE_`/`REACT_APP_`/`NEXT_PUBLIC_`) carrying secret names | Tested |
| 8 | `js_prototype_pollution_pattern_scan.py` | Offline | Flag unsafe recursive merge/assign patterns in JS source files | Tested |
| 9 | `js_open_redirect_sink_scan.py` | Offline | Flag unvalidated `location.href`/`window.open` assignments from URL params | Tested |
| 10 | `js_csp_inline_inventory.py` | Offline | Inventory inline `<script>` tags and event handlers to aid CSP rollout | Tested |
| 11 | `js_dependency_license_checker.py` | Offline | Audit `package-lock.json` licenses and deprecated flags offline | Tested |
| 12 | `js_npm_script_hook_auditor.py` | Offline | Review `package.json` `preinstall`/`postinstall` lifecycle scripts for risk | Tested |
| 13 | `js_websocket_origin_checker.py` | Offline | Extract WebSocket URLs and check TLS (`wss://`) usage in frontend code | Tested |
| 14 | `js_graphql_query_extractor.py` | Offline | Extract embedded GraphQL operations from JS bundles for schema review | Tested |
| 15 | `html_meta_security_auditor.py` | Offline | Audit HTML `<meta>` tags (CSP, referrer, refresh redirects, viewport) | Tested |

## 7. Cloud and Infrastructure Configuration Auditing (20 — paused per user focus on Web/App/Mobile)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `dockerfile_security_linter.py` | Offline | Static Dockerfile security linter (root, `:latest`, secrets, curl\|sh) | Tested |
| 2 | `docker_compose_auditor.py` | Offline | Audit `docker-compose.yml` for `privileged`, host net, socket mounts | Tested |
| 3 | `k8s_pod_security_auditor.py` | Offline | Audit Kubernetes YAML against Pod Security Standards (baseline/restricted) | Tested |
| 4 | `k8s_rbac_auditor.py` | Offline | Flag wildcard verbs/resources and cluster-admin bindings in K8s RBAC YAML | Tested |
| 5 | `k8s_network_policy_checker.py` | Offline | Identify namespaces/workloads lacking NetworkPolicy ingress/egress rules | Not Applicable |
| 6 | `k8s_secret_env_auditor.py` | Offline | Check manifests for literal env secrets vs `secretKeyRef`/CSI stores | Not Applicable |
| 7 | `k8s_ingress_tls_auditor.py` | Offline | Verify Ingress specs enforce TLS, secure annotations, and valid hosts | Not Applicable |
| 8 | `helm_values_security_linter.py` | Offline | Scan Helm `values.yaml` for unsafe defaults and plaintext endpoints | Not Applicable |
| 9 | `terraform_s3_policy_auditor.py` | Offline | Flag public ACLs, missing encryption, and wildcard bucket policies in TF | Tested |
| 10 | `terraform_sg_auditor.py` | Offline | Flag `0.0.0.0/0` ingress on admin/DB ports in Terraform configs | Tested |
| 11 | `terraform_iam_policy_auditor.py` | Offline | Audit IAM JSON/TF policies for `*:*` actions and PassRole risks | Not Applicable |
| 12 | `terraform_state_secret_checker.py` | Offline | Check `.tfstate` snapshots offline for sensitive attribute key names (redacted) | Not Applicable |
| 13 | `aws_iam_policy_linter.py` | Offline | Standalone IAM JSON policy auditor with least-privilege findings | Tested |
| 14 | `azure_nsg_export_auditor.py` | Offline | Audit exported Azure NSG rule JSON for broad inbound access | Not Applicable |
| 15 | `gcp_iam_binding_auditor.py` | Offline | Audit exported GCP IAM bindings for `allUsers`/`allAuthenticatedUsers` | Not Applicable |
| 16 | `github_actions_workflow_auditor.py` | Offline | Audit `.github/workflows/*.yml` for unpinned actions, `pull_request_target`, permissions | Tested |
| 17 | `ci_cd_secret_exposure_checker.py` | Offline | Check CI configs for echoed secrets or unsafe untrusted interpolation | Not Applicable |
| 18 | `nginx_security_config_auditor.py` | Offline | Audit `nginx.conf` for `autoindex`, weak TLS, server_tokens, timeouts | Tested |
| 19 | `systemd_unit_hardening_auditor.py` | Offline | Score systemd service files for sandboxing directives (`NoNewPrivileges`, etc.) | Not Applicable |
| 20 | `env_file_hygiene_auditor.py` | Offline | Check `.env.example` / deployment env specs for debug flags and secrets | Not Applicable |

## 8. Source Code, Dependency and Secret Analysis (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `secret_pattern_scanner.py` | Offline | Entropy-aware secret scanner with strict redaction and ignore markers | Tested |
| 2 | `dependency_manifest_auditor.py` | Offline | Parse Python/npm manifests, audit pinning, emit OSV batch queries | Tested |
| 3 | `python_ast_security_linter.py` | Offline | AST-based Python checks (`eval`, `exec`, `pickle`, `shell=True`, weak hashes) | Tested |
| 4 | `sql_string_concat_detector.py` | Offline | AST/regex detector for non-parameterized SQL query construction | Tested |
| 5 | `command_exec_pattern_scanner.py` | Offline | Flag unsafe OS command APIs with non-literal args across Python/JS | Tested |
| 6 | `path_traversal_sink_auditor.py` | Offline | Flag unvalidated path joins/opens in web handlers (static AST review) | Tested |
| 7 | `unsafe_deserialization_scanner.py` | Offline | Detect `yaml.load`, `pickle.loads`, `marshal.loads` without safe loaders | Tested |
| 8 | `xml_parser_xxe_config_checker.py` | Offline | Flag stdlib XML parser calls where `defusedxml` is recommended | Tested |
| 9 | `weak_crypto_usage_scanner.py` | Offline | Detect MD5/SHA1/DES/RC4/ECB usage in source code with context notes | Tested |
| 10 | `hardcoded_url_ip_scanner.py` | Offline | Find hardcoded plaintext URLs, internal IPs, and debug endpoints in code | Tested |
| 11 | `debug_mode_config_scanner.py` | Offline | Detect `DEBUG=True`, permissive hosts, and dev flags in repo configs | Tested |
| 12 | `gitignore_secret_hygiene_checker.py` | Offline | Verify `.gitignore` excludes `.env`, key files, and credential stores | Tested |
| 13 | `sbom_cyclonedx_generator.py` | Offline | Generate minimal CycloneDX JSON SBOM from Python/npm manifests | Tested |
| 14 | `sbom_spdx_validator.py` | Offline | Validate SPDX JSON SBOM required fields and package metadata | Tested |
| 15 | `osv_batch_response_triager.py` | Offline | Triage saved OSV `/v1/querybatch` JSON results into prioritized findings | Tested |
| 16 | `lockfile_diff_auditor.py` | Offline | Diff dependency lockfiles to review newly added packages and upgrades | Tested |
| 17 | `typosquat_similarity_checker.py` | Offline | Flag manifest package names closely resembling popular packages (offline list) | Tested |
| 18 | `license_compliance_scanner.py` | Offline | Classify exported dependency license inventories against allow/deny policy | Tested |
| 19 | `tls_verify_disabled_scanner.py` | Offline | Detect `verify=False`, `CERT_NONE`, and `rejectUnauthorized: false` in code | Tested |
| 20 | `log_injection_pattern_checker.py` | Offline | Flag raw request/user inputs formatted into security logs without sanitization | Tested |

## 9. Vulnerability Validation and Evidence Collection (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `finding_deduplicator.py` | Offline | Normalize and deduplicate JSON/SARIF findings preserving provenance | Tested |
| 2 | `evidence_bundle_manifest.py` | Offline | Package sanitized evidence files with SHA-256 checksums and chain-of-custody | Tested |
| 3 | `evidence_integrity_verifier.py` | Offline | Verify evidence bundles against SHA-256 manifest to detect tampering | Tested |
| 4 | `evidence_redactor.py` | Offline | Redact emails, bearer tokens, cookies, and API keys from logs/HAR/JSON | Tested |
| 5 | `sarif_exporter.py` | Offline | Convert SENTINEL-X JSON reports to OASIS SARIF v2.1.0 | Tested |
| 6 | `sarif_validator.py` | Offline | Validate SARIF v2.1.0 structural fields and rule references offline | Tested |
| 7 | `remediation_diff_verifier.py` | Offline | Compare pre-fix vs post-fix scan reports to track resolved/regressed findings | Tested |
| 8 | `false_positive_suppression_manager.py` | Offline | Apply versioned, expiring suppression rules with mandatory rationale | Tested |
| 9 | `finding_confidence_scorer.py` | Offline | Recompute evidence-backed confidence ratings without inflating unverified items | Tested |
| 10 | `reproduction_note_validator.py` | Offline | Lint finding JSON entries for complete scope, steps, impact, and remediation fields | Tested |
| 11 | `http_capture_normalizer.py` | Offline | Normalize raw HTTP req/res captures into redacted JSON evidence objects | Tested |
| 12 | `baseline_regression_gate.py` | Offline | CI gate exiting non-zero only on net-new findings vs approved baseline | Tested |
| 13 | `finding_sla_tracker.py` | Offline | Compute overdue remediation status from finding timestamps and SLA policy | Tested |
| 14 | `synthetic_data_fixture_checker.py` | Offline | Verify test-evidence fixtures contain no real-looking PII or live credentials | Tested |
| 15 | `report_markdown_renderer.py` | Offline | Render deduplicated SENTINEL-X JSON reports into clean Markdown summaries | Tested |

## 10. Security Intelligence, CWE and Risk Analysis (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `cwe_risk_prioritizer.py` | Offline | Enrich findings with curated CWE context and rank priority (optional KEV) | Tested |
| 2 | `cwe_xml_catalog_parser.py` | Offline | Safely parse local MITRE CWE XML catalog dumps (defused) to JSON index | Tested |
| 3 | `capec_mapping_helper.py` | Offline | Map CWE IDs to high-level CAPEC parent categories using local exports | Tested |
| 4 | `nvd_json_feed_filter.py` | Offline | Filter saved NIST NVD API v2 JSON responses by product/severity/date | Tested |
| 5 | `kev_catalog_matcher.py` | Offline | Cross-reference asset CVE inventories against offline CISA KEV JSON | Tested |
| 6 | `epss_csv_enricher.py` | Offline | Enrich CVE lists with EPSS scores from an offline EPSS CSV export | Tested |
| 7 | `owasp_asvs_coverage_mapper.py` | Offline | Map SENTINEL-X findings to OWASP ASVS verification categories | Tested |
| 8 | `owasp_api_top10_mapper.py` | Offline | Roll up API findings by OWASP API Security Top 10 (2023) categories | Tested |
| 9 | `risk_matrix_calculator.py` | Offline | Compute asset-adjusted likelihood × impact risk tiers with rationale | Tested |
| 10 | `cvss_json_summary_stats.py` | Offline | Summarize severity distributions across exported CVE/NVD JSON datasets | Tested |
| 11 | `security_debt_burndown.py` | Offline | Track open/closed finding counts across historical JSON snapshots | Tested |
| 12 | `control_gap_matrix.py` | Offline | Build defensive control coverage matrix from findings vs ASVS/CIS themes | Tested |
| 13 | `advisory_dedup_aggregator.py` | Offline | Merge overlapping NVD/OSV/vendor advisories by CVE/GHSA alias | Tested |
| 14 | `remediation_grouping_planner.py` | Offline | Cluster findings by root-cause fix (e.g., proxy header, dependency bump) | Tested |
| 15 | `executive_metrics_generator.py` | Offline | Compute concise KPI summary JSON (MTTR, verified %, top CWE families) | Tested |

## 11. Original Python Security Utilities (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `scope_policy_validator.py` | Offline | Validate `scope.json` policies and test candidate URLs/hosts/categories | Tested |
| 2 | `url_canonicalizer.py` | Offline | Safely canonicalize URLs, decode safe segments, and strip tracking params | Tested |
| 3 | `ip_cidr_toolkit.py` | Offline | Aggregate, subtract, intersect, and classify IP/CIDR lists offline | Tested |
| 4 | `hash_checksum_verifier.py` | Offline | Compute/verify SHA-256/SHA-512 checksum manifests for downloaded artifacts | Tested |
| 5 | `entropy_analyzer.py` | Offline | Compute Shannon entropy and charset stats on strings/files for triage | Tested |
| 6 | `base64_safe_inspector.py` | Offline | Safely decode and classify Base64/Base64url blobs with size limits | Tested |
| 7 | `json_schema_validator_cli.py` | Offline | Validate JSON config/report files against local JSON Schemas | Tested |
| 8 | `yaml_lint_safe.py` | Offline | Parse YAML with `safe_load` only, catching duplicate keys and anchors | Tested |
| 9 | `log_timestamp_normalizer.py` | Offline | Normalize mixed-timezone security logs to sorted UTC ISO-8601 JSONL | Tested |
| 10 | `csv_formula_injection_checker.py` | Offline | Audit exported CSV reports for leading `=`, `+`, `-`, `@` spreadsheet formulas | Tested |
| 11 | `file_magic_mismatch_checker.py` | Offline | Compare file extensions against basic magic-byte signatures | Tested |
| 12 | `symlink_escape_auditor.py` | Offline | Scan local directories for symlinks resolving outside a root boundary | Tested |
| 13 | `archive_zip_slip_inspector.py` | Offline | Inspect `.zip`/`.tar` member paths for traversal or bombs without extracting | Tested |
| 14 | `regex_redos_heuristic_linter.py` | Offline | Flag potentially catastrophic backtracking patterns in regex lists | Tested |
| 15 | `report_bundle_packager.py` | Offline | Bundle reports, inventory snapshots, and manifests cleanly with checksums | Tested |

## 12. Mobile Application Security Analysis — Android & iOS (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `android_manifest_auditor.py` | Offline | OWASP MASVS `AndroidManifest.xml` auditor (`defusedxml`) | Tested |
| 2 | `android_network_sec_config_auditor.py` | Offline | Audit Android `network_security_config.xml` (user CA, cleartext, pins) | Tested |
| 3 | `android_apk_static_inspector.py` | Offline | Zero-extraction APK/AAB ZIP inspector with redacted asset secret scan | Tested |
| 4 | `ios_info_plist_auditor.py` | Offline | Audit iOS `Info.plist` (XML/binary) for ATS, sharing, schemes, secrets | Tested |
| 5 | `ios_entitlements_auditor.py` | Offline | Audit iOS `.entitlements` (debuggable, relaxed CS, keychain wildcards) | Tested |
| 6 | `mobile_source_security_scanner.py` | Offline | Static MASVS scanner for Kotlin/Java and Swift/Obj-C source code | Tested |
| 7 | `mobile_deeplink_inventory_auditor.py` | Offline | Cross-platform Android App Links / iOS Universal Links & schemes audit | Tested |
| 8 | `android_gradle_security_linter.py` | Offline | Audit `build.gradle(.kts)` for minify/shrink, signingConfig, HTTP repos, debug flags | Tested |
| 9 | `android_proguard_rules_auditor.py` | Offline | Review ProGuard/R8 rules for overly broad `-keep` and missing log stripping | Tested |
| 10 | `android_assetlinks_json_validator.py` | Offline | Validate `/.well-known/assetlinks.json` statements, SHA-256 fingerprints, scopes | Tested |
| 11 | `ios_aasa_json_validator.py` | Offline | Validate `apple-app-site-association` JSON paths, appIDs, and components | Tested |
| 12 | `ios_podfile_spm_auditor.py` | Offline | Audit `Podfile.lock` / `Package.resolved` for unpinned/HTTP/git refs | Tested |
| 13 | `mobile_api_endpoint_extractor.py` | Offline | Extract Retrofit/OkHttp/URLSession/GraphQL endpoints from mobile source | Tested |
| 14 | `mobile_pinning_config_checker.py` | Offline | Review TrustKit/OkHttp/Alamofire certificate-pinning snippets offline | Tested |
| 15 | `react_native_flutter_config_auditor.py` | Offline | Audit `app.json`/`pubspec.yaml`/RN configs for cleartext, debug, and secret keys | Tested |

## 13. SENTINEL-X Elite — Web App, API, Burp & Business Logic (136 — Defensive/Offline/Static)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `burp_xml_item_parser.py` | Offline | Safe `defusedxml` Burp XML history parser with strict secret/body redaction | Tested |
| 2 | `burp_authz_diff_analyzer.py` | Offline | A-vs-B-vs-unauth authorized test response diff analyzer for BOLA/BFLA (redacted) | Tested |
| 3 | `burp_request_param_profiler.py` | Offline | Deep query/JSON/form/XML parameter profiler (Burp XML or raw HTTP, redacted) | Tested |
| 4 | `business_logic_openapi_auditor.py` | Offline | OpenAPI WSTG-BUSL auditor (client prices/roles, negative qty, idempotency, state) | Tested |
| 5 | `har_business_logic_reviewer.py` | Offline | HAR checkout/wallet/coupon flow reviewer (redacted client-trusted fields & dupes) | Tested |
| 6 | `workflow_state_machine_auditor.py` | Offline | FSM JSON/YAML auditor for critical-step bypasses & terminal resurrection (CWE-841) | Tested |
| 7 | `multitenant_isolation_ast_auditor.py` | Offline | Python AST auditor for Django/SQLAlchemy queries lacking tenant/owner filters | Tested |
| 8 | `bfla_route_privilege_matrix_auditor.py` | Offline | Python AST route decorator auditor for missing BFLA auth/role guards | Tested |
| 9 | `ssti_template_sink_auditor.py` | Offline | Static SSTI template sink auditor (Jinja2/Mako/EJS/Pug/Twig/ERB; zero payloads) | Tested |
| 10 | `nosql_query_sink_auditor.py` | Offline | Static MongoDB/Mongoose NoSQL injection pattern auditor (`$where`, raw `req.body`) | Tested |
| 11 | `ldap_xpath_sink_auditor.py` | Offline | Static LDAP filter & XPath dynamic query sink auditor (zero payloads) | Tested |
| 12 | `ssrf_fetch_sink_auditor.py` | Offline | Static outbound HTTP fetch sink auditor for missing allowlist/redirect guards | Tested |
| 13 | `lfi_template_include_auditor.py` | Offline | Static PHP/Node/Python/Ruby dynamic include/sendFile/import sink auditor | Tested |
| 14 | `cache_deception_config_auditor.py` | Offline | Proxy config & HAR auditor for Web Cache Deception & unkeyed poisoning headers | Tested |
| 15 | `http_smuggling_proxy_config_auditor.py` | Offline | Nginx/HAProxy/Apache/Envoy HTTP framing & desync-hardening auditor (CWE-444) | Tested |
| 16 | `dual_entropy_secret_baseline_auditor.py` | Offline | Dual Base64/Hex entropy + keyword secret auditor with SHA-256 baseline suppression (redacted) | Tested |
| 17 | `python_security_assert_and_cookie_ast.py` | Offline | Python AST web-handler auditor (`assert`, silent `except: pass`, `mark_safe` XSS, `0.0.0.0`) | Tested |
| 18 | `password_reset_flow_auditor.py` | Offline | Static password-reset ATO auditor (weak tokens, Host poisoning, response leaks, expiry/reuse) | Tested |
| 19 | `email_verification_logic_auditor.py` | Offline | Static email-verification & email-change ATO auditor (client-controlled flags, re-verify gaps) | Tested |
| 20 | `session_fixation_rotation_auditor.py` | Offline | Static session-fixation auditor (Python/Express/PHP missing ID rotation on login) | Tested |
| 21 | `race_condition_db_locking_auditor.py` | Offline | Static TOCTOU / double-spend DB-locking auditor (no concurrent network flooding) | Tested |
| 22 | `client_side_authz_leak_auditor.py` | Offline | Frontend JS/TS auditor for Web Storage roles, client-only authz gates, and bypass flags | Tested |
| 23 | `graphql_batching_alias_policy_auditor.py` | Offline | GraphQL server config auditor (batching, introspection, playground, stacktraces, depth limits) | Tested |
| 24 | `openapi_stateful_link_security_checker.py` | Offline | OpenAPI CRUD auth-skew, item `403`/`404` contract, and dangling `links.operationId` checker | Tested |
| 25 | `burp_repeater_diff_normalizer.py` | Offline | Burp Repeater raw HTTP response diff normalizer (volatile headers stripped, secrets redacted) | Tested |
| 26 | `webhook_hmac_signature_auditor.py` | Offline | Inbound webhook HMAC auditor (missing verify, timing-unsafe `==`, raw body, replay window) | Tested |
| 27 | `cors_origin_regex_bypass_auditor.py` | Offline | Static CORS origin-bypass auditor (substring, prefix, dotless suffix, reflection, `null`) | Tested |
| 28 | `jwt_verification_code_auditor.py` | Offline | Static JWT verification code auditor (`verify_signature: False`, `none`, `jwt.decode`, `jku`/`kid`) | Tested |
| 29 | `hf_cwe_patch_diff_analyzer.py` | Offline | Zero-ML analyzer for local `CIRCL/vulnerability-cwe-patch`-schema JSON/JSONL Base64 diffs | Tested |
| 30 | `burp_sitemap_endpoint_clusterer.py` | Offline | Burp XML/HAR/URL path-template clusterer (`{int}`/`{uuid}`/`{hex24}`, parallel `/v1`/`/v2`, redacted) | Tested |
| 31 | `oauth_oidc_code_flow_auditor.py` | Offline | Static OAuth 2.0 / OIDC code-flow auditor (`state`, PKCE, `nonce`, implicit, query/log token leaks) | Tested |
| 32 | `mass_assignment_orm_auditor.py` | Offline | Multi-language ORM/schema mass-assignment auditor (Django, Pydantic, Mongoose, Prisma, Rails, Laravel) | Tested |
| 33 | `file_upload_handler_auditor.py` | Offline | Static file-upload auditor (client filename/MIME trust, active ext, zip-slip, size/ext caps) | Tested |
| 34 | `idor_parameter_binding_ast_auditor.py` | Offline | Python AST auditor for Flask/FastAPI/Django routes binding object IDs without ownership checks | Tested |
| 35 | `graphql_resolver_authz_auditor.py` | Offline | GraphQL resolver authz, raw-arg ORM forwarding, and client object/tenant ID scoping auditor | Tested |
| 36 | `websocket_auth_origin_code_auditor.py` | Offline | Server-side WebSocket CSWSH Origin, handshake auth, and room-join membership auditor | Tested |
| 37 | `nextjs_react_server_action_auditor.py` | Offline | Next.js / React App Router auditor (Server Actions, `dangerouslySetInnerHTML`, `NEXT_PUBLIC_` secrets, redirects) | Tested |
| 38 | `spring_express_middleware_order_auditor.py` | Offline | Express middleware-ordering, `trust proxy`, dotfiles/root static, and Spring Security config auditor | Tested |
| 39 | `saml_assertion_code_auditor.py` | Offline | Static SAML/SSO consumer auditor (`strict`, signed assertions, `InResponseTo`, audience, SHA-1) | Tested |
| 40 | `payment_webhook_amount_integrity_auditor.py` | Offline | Static checkout/payment integrity auditor (client amounts, redirect status trust, idempotency, bounds) | Tested |
| 41 | `cache_key_poisoning_code_auditor.py` | Offline | Static unkeyed forwarding-header & URL/method override header auditor (cache poisoning / ACL bypass) | Tested |
| 42 | `rate_limit_auth_route_auditor.py` | Offline | Static route auditor flagging sensitive auth/OTP/reset/coupon endpoints lacking visible rate limiters | Tested |
| 43 | `csp_nonce_and_dom_xss_sink_correlator.py` | Offline | Correlates weakened CSP `script-src` policies with React/Vue/Angular/Jinja/EJS/HBS raw-HTML sinks | Tested |
| 44 | `agent_triage_bundle_builder.py` | Offline | Merges SENTINEL-X JSON/SARIF reports into a secret-scrubbed, prioritized, AI/CI-ready triage bundle | Tested |
| 45 | `burp_issue_to_sentinelx_converter.py` | Offline | Safe `defusedxml` Burp XML `<issues>` converter to normalized redacted SENTINEL-X JSON (`potential`) | Tested |
| 46 | `django_settings_security_auditor.py` | Offline | Django `settings.py` AST security auditor (`DEBUG`, `ALLOWED_HOSTS`, cookies, HSTS, hashers, redacted secret) | Tested |
| 47 | `flask_fastapi_config_security_auditor.py` | Offline | Flask/FastAPI config auditor (`debug=True`, `SECRET_KEY`, CSRF, wildcard CORS+creds, `TrustedHostMiddleware`) | Tested |
| 48 | `api_key_header_exposure_har_auditor.py` | Offline | HAR API key/token transport auditor (query params, plaintext HTTP, cross-host reuse, `no-store`, redacted) | Tested |
| 49 | `burp_scope_json_auditor.py` | Offline | Burp Suite Target Scope JSON auditor (unanchored/broad regexes, HTTP rules, missing safety excludes) | Tested |
| 50 | `cvss31_base_score_calculator.py` | Offline | Deterministic FIRST CVSS v3.1 Base Score calculator and inflated-severity sanity checker | Tested |
| 51 | `vulnerability_report_lint_checker.py` | Offline | Pentest/bounty report draft linter (required sections + raw JWT/Bearer/AWS/Cookie secret-leak guard) | Tested |
| 52 | `engagement_scope_matrix_auditor.py` | Offline | Scope-policy governance validator (auth ref, window, exclusions, rate limits, synthetic test accounts) | Tested |
| 53 | `html_template_autoescape_auditor.py` | Offline | Template autoescape bypass auditor (Jinja2, Django, Go `text/template`, Rails, Handlebars, Pug) | Tested |
| 54 | `sql_orm_raw_query_ast_auditor.py` | Offline | Multi-language ORM raw-SQL escape-hatch auditor (Django, SQLAlchemy, Prisma, Sequelize, Rails) | Tested |
| 55 | `redirect_uri_open_redirect_code_auditor.py` | Offline | Server-side open-redirect handler auditor (Flask, Django, FastAPI, Express, PHP, Rails, Go) | Tested |
| 56 | `cookie_jar_attribute_diff_auditor.py` | Offline | `Set-Cookie` security-attribute regression diff auditor (Secure/HttpOnly/SameSite/Domain, redacted) | Tested |
| 57 | `openapi_unused_security_scheme_auditor.py` | Offline | OpenAPI `securitySchemes` auditor (query apiKey, legacy OAuth flows, HTTP URLs, unused/undefined refs) | Tested |
| 58 | `http_security_txt_and_headers_matrix.py` | Offline | Multi-host HTTP security-header posture matrix and cross-subdomain drift comparator | Tested |
| 59 | `finding_retest_checklist_generator.py` | Offline | Converts SENTINEL-X JSON/triage bundles into SLA-tagged remediation retest & closure checklists | Tested |
| 60 | `webapp_pentest_project_orchestrator.py` | Offline | Runs local offline SENTINEL-X auditors into one consolidated redacted `triage_bundle.json` (zero network) | Tested |
| 61 | `java_spring_web_security_auditor.py` | Offline | Java/Spring Boot auditor (deserialization, CORS wildcard, SQL concat, cmd exec, RestTemplate SSRF, Actuator) | Tested |
| 62 | `php_laravel_web_security_auditor.py` | Offline | PHP/Laravel auditor (`unserialize`, `eval`, `extract`, raw SQL, Blade `{!! !!}`, `APP_DEBUG`, CORS) | Tested |
| 63 | `go_http_gin_echo_security_auditor.py` | Offline | Go web/API auditor (`InsecureSkipVerify`, `fmt.Sprintf` SQL, `sh -c`, `ReadHeaderTimeout`, CORS) | Tested |
| 64 | `ruby_rails_security_auditor.py` | Offline | Ruby on Rails auditor (`YAML.load`, `Marshal.load`, `eval`, `constantize`/`send`, CSRF skip, `URI.open`) | Tested |
| 65 | `nodejs_express_deser_ssrf_auditor.py` | Offline | Node.js/Express high-impact sink auditor (`eval`, `vm`, `unserialize`, `exec`, outbound SSRF, `res.send`) | Tested |
| 66 | `xxe_xml_parser_multi_lang_auditor.py` | Offline | Multi-language XXE config auditor (Java factories, Python lxml, PHP `LIBXML_NOENT`, libxmljs, .NET DTD) | Tested |
| 67 | `crlf_response_splitting_code_auditor.py` | Offline | Multi-language HTTP response-header / CRLF user-input auditor (CWE-113) | Tested |
| 68 | `content_disposition_download_auditor.py` | Offline | File-download handler auditor (`inline`, dynamic filenames, missing `nosniff`) | Tested |
| 69 | `subdomain_takeover_cname_offline_checker.py` | Offline | Offline DNS CNAME export reviewer for stale SaaS targets (zero DNS/HTTP probing; `potential`) | Tested |
| 70 | `graphql_federation_subgraph_auditor.py` | Offline | Apollo Federation / GraphQL subgraph SDL auditor (`@shareable`, `@auth`/`@requiresScopes`) | Tested |
| 71 | `api_pagination_dos_code_auditor.py` | Offline | API pagination/query-limit upper-bound auditor (`limit`/`page_size`/`take`, API4:2023) | Tested |
| 72 | `mfa_totp_otp_code_auditor.py` | Offline | MFA/OTP/TOTP auditor (weak PRNG, response leak, timing compare, retry lockout, expiry) | Tested |
| 73 | `password_change_session_revocation_auditor.py` | Offline | Password-change & MFA-disable step-up auth and session-revocation auditor | Tested |
| 74 | `http_trace_method_and_verb_tamper_auditor.py` | Offline | HTTP `TRACE`/`TRACK`, mixed GET/mutating route, and `app.all()` verb-tampering auditor | Tested |
| 75 | `postmessage_and_iframe_bridge_auditor.py` | Offline | Deep JS/TS `postMessage` origin, wildcard targetOrigin, and `event.data` DOM-sink auditor | Tested |
| 76 | `jwt_jwk_confusion_config_auditor.py` | Offline | JWT/JWK algorithm-confusion auditor (mixed RS/HS algs, pubkey HMAC, `jku`/`x5u` fetch, embedded `jwk`) | Tested |
| 77 | `graphql_persisted_query_apq_auditor.py` | Offline | GraphQL APQ cache-bound and `csrfPrevention: false` config auditor (API4:2023) | Tested |
| 78 | `api_version_shadow_route_diff_auditor.py` | Offline | OpenAPI v1-vs-v2 regression diff (auth removed, new unauth routes, dropped `429`) | Tested |
| 79 | `burp_request_smuggling_header_lint.py` | Offline | Raw HTTP RFC 9112 framing linter (CL+TE, duplicate CL/Host, obfuscated TE, bare LF) | Tested |
| 80 | `csrf_samesite_form_token_correlator.py` | Offline | Correlates HTML POST forms missing CSRF tokens against cookie `SameSite` policy | Tested |
| 81 | `frontend_oauth_token_storage_auditor.py` | Offline | SPA auditor for OAuth/JWT tokens in Web Storage, `document.cookie`, or `location.hash` | Tested |
| 82 | `cookie_prefix_compliance_checker.py` | Offline | RFC 6265bis `__Host-` / `__Secure-` cookie-prefix compliance checker (values discarded) | Tested |
| 83 | `coupon_referral_abuse_code_auditor.py` | Offline | Coupon/promo/referral business-logic auditor (expiry, caps, self-referral, client discount) | Tested |
| 84 | `subscription_plan_gate_code_auditor.py` | Offline | SaaS plan/tier/feature-gate auditor (client-controlled tier, fail-open `except: return True`) | Tested |
| 85 | `password_hash_timing_and_truncation_auditor.py` | Offline | Password plaintext compare, weak hash, logging, low bcrypt/PBKDF2 cost auditor | Tested |
| 86 | `aspnet_dotnet_web_security_auditor.py` | Offline | ASP.NET Core / C# auditor (`BinaryFormatter`, `FromSqlRaw`, CORS, TLS bypass, `Web.config`) | Tested |
| 87 | `svelte_angular_dom_xss_auditor.py` | Offline | Svelte `{@html}` and Angular `bypassSecurityTrust*`/`[innerHTML]` DOM-XSS auditor | Tested |
| 88 | `source_map_secret_and_route_auditor.py` | Offline | Offline JS `.map` source-map auditor (`sourcesContent`, privileged routes, redacted secrets) | Tested |
| 89 | `http_cache_deception_url_pattern_checker.py` | Offline | Offline HAR Web Cache Deception checker (auth cache-hit headers & delimiter/suffix paths) | Tested |
| 90 | `api_error_leak_har_auditor.py` | Offline | Offline HAR SQL/stack-trace/path/debug-page leak detector (response bodies redacted) | Tested |
| 91 | `sentinelx_release_health_audit.py` | Offline | Self-auditing toolkit health check (INVENTORY parity, AST syntax, test-file coverage, orphans) | Tested |
| 92 | `web_cache_proxy_header_misconfig_auditor.py` | Offline | Reverse-proxy cache auditor (`proxy_ignore_headers`, `POST` cache, missing `$host`, `/api/` valid) | Tested |
| 93 | `graphql_subscription_auth_auditor.py` | Offline | GraphQL WebSocket subscription auth, unscoped topic ID, and Origin/CSWSH auditor | Tested |
| 94 | `oidc_jwks_rotation_and_cache_auditor.py` | Offline | OIDC/JWKS client caching, rate-limit, excessive clock skew, TLS, and `iss`/`aud` pinning auditor | Tested |
| 95 | `api_bulk_endpoint_export_auditor.py` | Offline | Bulk export & batch-ID tenant-scope, array-size cap, and CSV formula-injection auditor | Tested |
| 96 | `pdf_generator_ssrf_html_auditor.py` | Offline | HTML-to-PDF/headless browser SSRF/LFI config auditor (`wkhtmltopdf`, WeasyPrint, Puppeteer, Dompdf) | Tested |
| 97 | `image_processing_magick_svg_auditor.py` | Offline | ImageMagick/Ghostscript shell, Pillow/sharp pixel-flood, and CairoSVG `unsafe=True` auditor | Tested |
| 98 | `email_header_injection_smtp_auditor.py` | Offline | Transactional email header CRLF, SMTP TLS bypass, and HTML email interpolation auditor | Tested |
| 99 | `markdown_rich_text_xss_auditor.py` | Offline | Markdown renderer XSS auditor (`html: true`, `sanitize: false`, `rehypeRaw` without sanitize) | Tested |
| 100 | `dns_rebinding_ssrf_guard_auditor.py` | Offline | Audits fragile string-only SSRF blocklists and unguarded redirect following (CWE-918) | Tested |
| 101 | `regex_auth_bypass_and_redos_auditor.py` | Offline | Unanchored URL/origin allowlist regex, unescaped dot, and nested-quantifier ReDoS auditor | Tested |
| 102 | `prototype_pollution_backend_ast_auditor.py` | Offline | Node.js backend prototype-pollution auditor (`qs` `allowPrototypes`, deep merge, nested assign) | Tested |
| 103 | `api_graphql_error_formatter_auditor.py` | Offline | GraphQL `maskedErrors: false`, stack-trace return, and raw `variables` logging auditor | Tested |
| 104 | `nginx_location_alias_traversal_auditor.py` | Offline | Nginx off-by-slash `alias` traversal, `merge_slashes off`, `autoindex`, and `add_header` shadowing | Tested |
| 105 | `multi_tenant_cache_key_auditor.py` | Offline | Redis/Memcached cache-key tenant/user scoping and unsafe `pickle`/`yaml` deserialization auditor | Tested |
| 106 | `har_idor_review_queue_builder.py` | Offline | Offline HAR BOLA/IDOR review-queue builder for two-test-account verification (strictly redacted) | Tested |
| 107 | `offline_attack_surface_modeler.py` | Offline | Original offline web attack-surface & trust-boundary modeler (JSON + Markdown, redacted) | Tested |
| 108 | `soap_wsdl_security_auditor.py` | Offline | Safe `defusedxml` SOAP/WSDL auditor (HTTP endpoints, rpc/encoded, risky params, WS-Security) | Tested |
| 109 | `wordpress_config_plugin_security_auditor.py` | Offline | Static WordPress `wp-config.php`/plugin/theme auditor (`WP_DEBUG`, `DB_PASSWORD`, `$wpdb`, REST perms) | Tested |
| 110 | `spring_spel_ognl_el_sink_auditor.py` | Offline | Static Java SpEL, OGNL, EL, Groovy, and FreeMarker/Velocity expression-injection auditor | Tested |
| 111 | `redis_couchdb_nosql_sink_auditor.py` | Offline | Static Redis Lua/raw-command/plaintext URL and CouchDB Mango `_find` auditor | Tested |
| 112 | `jsp_tomcat_include_traversal_auditor.py` | Offline | Static JSP/Servlet/Tomcat include, `RequestDispatcher`, `new File`, and `DefaultServlet` auditor | Tested |
| 113 | `signed_link_hmac_redirect_auditor.py` | Offline | Static signed-link/magic-link auditor (weak hash, non-const compare, expiry, naive SHA256 MAC) | Tested |
| 114 | `host_header_routing_config_auditor.py` | Offline | Nginx/HAProxy/Varnish Host-header routing & cache-key auditor (`$http_host`, catch-all, `vcl_hash`) | Tested |
| 115 | `php_file_inclusion_wrapper_auditor.py` | Offline | Static PHP LFI/RFI & stream-wrapper auditor (`include`, `file_get_contents`, `allow_url_include`) | Tested |
| 116 | `js_spa_hidden_route_role_extractor.py` | Offline | Offline SPA bundle client-route & privileged-route extractor (RBAC review queue) | Tested |
| 117 | `xpath_engine_multi_lang_auditor.py` | Offline | Multi-language static XPath 1.0 injection auditor (Python lxml, Java, PHP DOMXPath, C#) | Tested |
| 118 | `js_beautify_and_sink_context_analyzer.py` | Offline | Safe minified-JS formatter and redacted security-keyword context extractor | Tested |
| 119 | `well_known_exposure_catalog_auditor.py` | Offline | Offline HAR/JSON HTTP 200 sensitive-path exposure auditor (detects SPA HTML fallbacks) | Tested |
| 120 | `apache_tomcat_web_xml_auditor.py` | Offline | Safe `defusedxml` Tomcat `web.xml` auditor (cookie flags, timeout, error-pages, method constraints) | Tested |
| 121 | `api_soap_rest_graphql_inventory_unifier.py` | Offline | Multi-protocol REST (OpenAPI) + GraphQL (SDL) + SOAP (WSDL) unified API inventory builder | Tested |
| 122 | `waf_access_log_anomaly_reviewer.py` | Offline | Web/WAF access-log anomaly reviewer (auth bursts, 5xx spikes, sensitive paths, IP-hashed) | Tested |
| 123 | `sigma_like_web_rule_validator.py` | Offline | Safe YAML linter for Sigma-style web/API detection rules (refs, levels, bare wildcards) | Tested |
| 124 | `grpc_auth_interceptor_code_auditor.py` | Offline | Static gRPC server TLS, reflection, and unary/stream auth-interceptor auditor | Tested |
| 125 | `trpc_procedure_authz_auditor.py` | Offline | Static tRPC procedure authz (`publicProcedure.mutation`) and `.input()` schema auditor | Tested |
| 126 | `supabase_rls_policy_sql_auditor.py` | Offline | Supabase/PostgreSQL RLS SQL migration auditor (`ENABLE RLS`, `USING(true)`, `SECURITY DEFINER`) | Tested |
| 127 | `firebase_firestore_rules_auditor.py` | Offline | Firebase Firestore/Storage `.rules` auditor (`if true`, missing owner check, test-mode dates) | Tested |
| 128 | `hasura_graphql_metadata_permission_auditor.py` | Offline | Hasura metadata YAML/JSON permission auditor (`anonymous`, `*` columns, empty write filters) | Tested |
| 129 | `keycloak_auth0_oidc_config_auditor.py` | Offline | Keycloak/Auth0/OIDC realm/client JSON auditor (`sslRequired`, wildcards, implicit, ROPC, PKCE) | Tested |
| 130 | `electron_desktop_webview_security_auditor.py` | Offline | Electron webview auditor (`nodeIntegration`, `contextIsolation`, `webSecurity`, `openExternal`) | Tested |
| 131 | `tauri_webview_config_auditor.py` | Offline | Tauri `tauri.conf.json` CSP and `shell`/`fs`/`http` allowlist auditor | Tested |
| 132 | `stripe_razorpay_webhook_config_auditor.py` | Offline | Stripe/Razorpay webhook SDK signature, raw-body, and event-ID deduplication auditor | Tested |
| 133 | `caddy_traefik_proxy_security_auditor.py` | Offline | Caddyfile and Traefik config auditor (`api.insecure`, TLS skip-verify, `browse`, `auto_https`) | Tested |
| 134 | `api_rate_limit_header_consistency_auditor.py` | Offline | Offline HAR rate-limit header hygiene and `429 Retry-After` auditor (no flooding) | Tested |
| 135 | `openapi_webhook_callback_ssrf_auditor.py` | Offline | OpenAPI webhook/callback URL-property `format: uri` / HTTPS pattern & signature auditor | Tested |
| 136 | `security_control_coverage_scorer.py` | Offline | 10-domain defensive security-control scorecard builder (JSON + Markdown) | Tested |
