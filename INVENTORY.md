# SENTINEL-X Script Inventory (Target: 205 Distinct Scripts)

Status definitions: `Planned` | `Implemented` | `Tested` | `Needs Fix` | `Not Applicable`.

> A script is marked `Tested` **only** after its unit tests, syntax/import checks, and CLI checks actually pass.

## Summary

| Category | Directory | Target | Tested | Tested | Planned |
|---|---|---:|---:|---:|---:|
| Passive Reconnaissance and Asset Analysis | `scripts/01_passive_recon/` | 20 | 1 | 0 | 19 |
| HTTP and Web Security Checks | `scripts/02_http_web/` | 25 | 3 | 0 | 22 |
| Network and TLS Security Analysis | `scripts/03_network_tls/` | 15 | 1 | 0 | 14 |
| API Security and OpenAPI Analysis | `scripts/04_api_openapi/` | 25 | 1 | 0 | 24 |
| Authentication and Session Security Analysis | `scripts/05_auth_session/` | 20 | 2 | 0 | 18 |
| JavaScript and Frontend Security Analysis | `scripts/06_js_frontend/` | 15 | 1 | 0 | 14 |
| Cloud and Infrastructure Configuration Auditing | `scripts/07_cloud_infra/` | 20 | 1 | 0 | 19 |
| Source Code, Dependency and Secret Analysis | `scripts/08_source_deps_secrets/` | 20 | 2 | 0 | 18 |
| Vulnerability Validation and Evidence Collection | `scripts/09_validation_evidence/` | 15 | 1 | 0 | 14 |
| Security Intelligence, CWE and Risk Analysis | `scripts/10_intel_cwe_risk/` | 15 | 1 | 0 | 14 |
| Original Python Security Utilities | `scripts/11_utilities/` | 15 | 1 | 0 | 14 |
| **Total** | | **205** | **15** | **0** | **190** |

## 1. Passive Reconnaissance and Asset Analysis (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `asset_scope_inventory.py` | Offline | Normalize, deduplicate, and scope-classify asset inventories | Tested |
| 2 | `dns_zone_file_auditor.py` | Offline | Audit BIND/zone files for dangling CNAMEs, wildcard records, and TTL hygiene | Planned |
| 3 | `spf_record_analyzer.py` | Offline | Parse SPF TXT records for lookup limits, `+all`, and syntax issues | Planned |
| 4 | `dmarc_policy_analyzer.py` | Offline | Evaluate DMARC records for enforcement level, alignment, and reporting URIs | Planned |
| 5 | `dkim_selector_auditor.py` | Offline | Inspect exported DKIM public key records for key length and validity | Planned |
| 6 | `caa_record_checker.py` | Offline | Analyze exported CAA records against expected CA issuers | Planned |
| 7 | `ct_log_export_parser.py` | Offline | Deduplicate exported Certificate Transparency JSON into asset candidates | Planned |
| 8 | `subdomain_exposure_diff.py` | Offline | Diff two passive asset snapshots to highlight newly observed hostnames | Planned |
| 9 | `robots_txt_auditor.py` | Offline/Scoped | Parse `robots.txt` for sensitive path hints and crawl-policy hygiene | Planned |
| 10 | `sitemap_xml_inventory.py` | Offline/Scoped | Safely parse `sitemap.xml` (defused) to extract route inventory | Planned |
| 11 | `security_txt_validator.py` | Offline/Scoped | Validate RFC 9116 `security.txt` fields, expiry, and contact URIs | Planned |
| 12 | `asn_prefix_classifier.py` | Offline | Classify IP inventories against exported ASN/prefix CSV mappings | Planned |
| 13 | `whois_expiry_tracker.py` | Offline | Track domain expiry dates from exported WHOIS/RDAP JSON files | Planned |
| 14 | `reverse_dns_csv_mapper.py` | Offline | Correlate PTR/IP exports to identify stale or mismatched naming | Planned |
| 15 | `cloud_cname_pattern_mapper.py` | Offline | Identify cloud-service CNAME ownership patterns from DNS exports | Planned |
| 16 | `http_archive_asset_miner.py` | Offline | Extract unique hosts, origins, and routes from HAR files | Planned |
| 17 | `url_parameter_inventory.py` | Offline | Normalize and inventory unique query/path parameters from URL lists | Planned |
| 18 | `tech_fingerprint_log_analyzer.py` | Offline | Summarize Server/X-Powered-By banners from captured header logs | Planned |
| 19 | `asset_criticality_tagger.py` | Offline | Tag assets by tier, environment, and exposure using rule YAML/JSON | Planned |
| 20 | `scope_overlap_detector.py` | Offline | Detect overlaps and gaps across multiple assessment scope policies | Planned |

## 2. HTTP and Web Security Checks (25)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `security_headers_auditor.py` | Offline/Scoped | Audit HTTP security response headers against OWASP guidance | Tested |
| 2 | `csp_policy_analyzer.py` | Offline | Parse and score CSP directives, nonces/hashes, and broad wildcards | Tested |
| 3 | `cors_config_auditor.py` | Offline | Audit captured CORS request/response headers for risky policies | Tested |
| 4 | `hsts_preload_checker.py` | Offline | Validate HSTS header eligibility for browser preload lists | Planned |
| 5 | `cache_control_auditor.py` | Offline | Flag cacheable headers on authenticated/sensitive captured responses | Planned |
| 6 | `referrer_policy_auditor.py` | Offline | Evaluate Referrer-Policy strings across captured responses | Planned |
| 7 | `permissions_policy_auditor.py` | Offline | Audit Permissions-Policy feature allowlists for over-broad grants | Planned |
| 8 | `coop_coep_corp_auditor.py` | Offline | Check cross-origin isolation header combinations | Planned |
| 9 | `redirect_chain_auditor.py` | Offline/Scoped | Audit redirect hops for HTTP downgrades and cross-domain hops | Planned |
| 10 | `http_methods_policy_checker.py` | Offline | Review `Allow` / `Access-Control-Allow-Methods` exposures | Planned |
| 11 | `error_page_leak_detector.py` | Offline | Scan captured HTTP error bodies for stack traces and framework paths | Planned |
| 12 | `verbose_banner_auditor.py` | Offline | Inventory version-leaking HTTP headers across multi-endpoint captures | Planned |
| 13 | `content_type_consistency_checker.py` | Offline | Flag JSON/HTML responses missing charset or mismatched MIME headers | Planned |
| 14 | `sri_integrity_auditor.py` | Offline | Check HTML pages for external `<script>`/`<link>` tags missing SRI hashes | Planned |
| 15 | `html_form_security_auditor.py` | Offline | Audit HTML forms for HTTPS action, autocomplete, and CSRF token hints | Planned |
| 16 | `mixed_content_detector.py` | Offline | Detect `http://` subresource references in HTTPS HTML captures | Planned |
| 17 | `iframe_sandbox_auditor.py` | Offline | Review `<iframe>` tags for missing or unsafe `sandbox` attributes | Planned |
| 18 | `clickjacking_defense_checker.py` | Offline | Compare `X-Frame-Options` vs CSP `frame-ancestors` conflicts | Planned |
| 19 | `http_header_injection_sanitizer_check.py` | Offline | Check exported header configs for CRLF/unsafe dynamic formatting patterns | Planned |
| 20 | `open_redirect_config_auditor.py` | Offline | Analyze redirect allowlists and route configs for suffix/prefix pitfalls | Planned |
| 21 | `vhost_header_diff_analyzer.py` | Offline | Compare response metadata across captured host-header fixtures | Planned |
| 22 | `well_known_config_auditor.py` | Offline | Audit captured `/.well-known/` files (change-password, security.txt, apple/android links) | Planned |
| 23 | `nginx_header_baseline_checker.py` | Offline | Verify Nginx configs set recommended response headers consistently | Planned |
| 24 | `apache_header_baseline_checker.py` | Offline | Verify Apache `.conf`/`.htaccess` header and directory-listing settings | Planned |
| 25 | `header_drift_comparator.py` | Offline | Diff response header baselines between staging and production exports | Planned |

## 3. Network and TLS Security Analysis (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `tls_cert_inspector.py` | Offline/Scoped | Inspect X.509 PEM/DER certs or scoped TLS peers for expiry, SAN, key size | Tested |
| 2 | `tls_protocol_version_auditor.py` | Offline/Scoped | Check negotiated TLS versions against TLS 1.2/1.3 baselines | Planned |
| 3 | `cipher_suite_policy_checker.py` | Offline | Grade cipher suite lists (TLS config or scan exports) for weak ciphers | Planned |
| 4 | `cert_chain_validator.py` | Offline | Verify local PEM certificate chain ordering and issuer/subject links | Planned |
| 5 | `cert_expiry_calendar.py` | Offline | Generate renewal timelines from a directory of PEM certs or exports | Planned |
| 6 | `openssl_config_auditor.py` | Offline | Review OpenSSL/TLS config snippets for deprecated protocols/curves | Planned |
| 7 | `ssh_config_hardener.py` | Offline | Audit `sshd_config` against password auth, root login, and cipher baselines | Planned |
| 8 | `ssh_key_metadata_auditor.py` | Offline | Check SSH public key files for weak types/lengths (RSA<2048, DSA) | Planned |
| 9 | `port_inventory_diff.py` | Offline | Compare exported service/port inventories to flag newly exposed ports | Planned |
| 10 | `firewall_rule_auditor.py` | Offline | Flag overly permissive `0.0.0.0/0` / `::/0` ingress rules in JSON/CSV exports | Planned |
| 11 | `nmap_xml_defensive_parser.py` | Offline | Safely parse Nmap XML (defused) into normalized exposed-service reports | Planned |
| 12 | `tls_san_coverage_checker.py` | Offline | Verify exported asset hostnames are covered by certificate SAN inventories | Planned |
| 13 | `mtls_config_auditor.py` | Offline | Check reverse-proxy mTLS snippets for client-cert verification gaps | Planned |
| 14 | `alpn_h2_policy_checker.py` | Offline | Review ALPN/HTTP2 config exports and compatibility settings | Planned |
| 15 | `pcap_metadata_summarizer.py` | Offline | Summarize TLS SNI/port metadata from exported packet summary JSON/CSV | Planned |

## 4. API Security and OpenAPI Analysis (25)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `openapi_security_auditor.py` | Offline | Audit OpenAPI 3.x / Swagger 2.0 specs for OWASP API Top 10 hygiene | Tested |
| 2 | `openapi_bola_surface_mapper.py` | Offline | Inventory object-ID parameters and ownership-boundary review points | Planned |
| 3 | `openapi_mass_assignment_checker.py` | Offline | Flag writable sensitive properties in POST/PUT/PATCH request schemas | Planned |
| 4 | `openapi_excessive_data_checker.py` | Offline | Detect broad response DTOs and PII-like fields across OpenAPI ops | Planned |
| 5 | `openapi_rate_limit_coverage.py` | Offline | Report endpoints missing 429 responses and rate-limit headers | Planned |
| 6 | `openapi_schema_strictness_linter.py` | Offline | Check maxLength, pattern, enum, format, and additionalProperties bounds | Planned |
| 7 | `openapi_spec_diff_security.py` | Offline | Diff two OpenAPI versions to catch auth removals and new unauth routes | Planned |
| 8 | `openapi_version_sprawl_detector.py` | Offline | Identify parallel v1/v2/beta routes and shadow-API indicators | Planned |
| 9 | `openapi_auth_matrix_exporter.py` | Offline | Export route-to-OAuth-scope/role matrix for access-control review | Planned |
| 10 | `openapi_pagination_bounds_checker.py` | Offline | Flag collection endpoints lacking limit/page bounds (API4) | Planned |
| 11 | `openapi_webhook_security_checker.py` | Offline | Review OpenAPI webhook definitions for signature header declarations | Planned |
| 12 | `openapi_file_upload_checker.py` | Offline | Flag multipart upload endpoints missing MIME/size constraints | Planned |
| 13 | `graphql_sdl_security_linter.py` | Offline | Audit GraphQL `.graphql` SDL files for auth directives and sensitive fields | Planned |
| 14 | `graphql_introspection_json_auditor.py` | Offline | Analyze exported introspection JSON for overly exposed mutations/fields | Planned |
| 15 | `graphql_query_complexity_analyzer.py` | Offline | Measure nesting depth, aliases, and batch risk on sample GraphQL queries | Planned |
| 16 | `grpc_proto_security_linter.py` | Offline | Inspect `.proto` definitions for sensitive fields, reflection hints, and validation | Planned |
| 17 | `postman_collection_auditor.py` | Offline | Audit Postman collections for hardcoded tokens, HTTP URLs, and auth hygiene | Planned |
| 18 | `har_api_inventory_builder.py` | Offline | Extract REST endpoints, methods, status codes, and headers from HAR files | Planned |
| 19 | `har_sensitive_data_detector.py` | Offline | Detect redacted PII/token exposure patterns in captured HAR responses | Planned |
| 20 | `api_gateway_route_auditor.py` | Offline | Audit exported Kong/Envoy/API Gateway route JSON for missing auth/TLS | Planned |
| 21 | `api_cors_preflight_matrix.py` | Offline | Build per-route CORS matrix from captured OPTIONS responses | Planned |
| 22 | `api_error_schema_auditor.py` | Offline | Check error response schemas for stack-trace or internal-field leaks | Planned |
| 23 | `api_id_entropy_checker.py` | Offline | Classify sample object IDs as sequential integers vs UUIDv4/opaque tokens | Planned |
| 24 | `api_ssrf_url_param_auditor.py` | Offline | Flag OpenAPI URL/callback/webhook parameters needing egress allowlists | Planned |
| 25 | `api_deprecation_sunset_checker.py` | Offline | Check `Sunset`/`Deprecation` header coverage across OpenAPI/HAR data | Planned |

## 5. Authentication and Session Security Analysis (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `cookie_security_auditor.py` | Offline/Scoped | Audit `Set-Cookie` headers for Secure, HttpOnly, SameSite, prefixes | Tested |
| 2 | `jwt_structure_auditor.py` | Offline | Audit JWT headers/claims offline without cracking or forging | Tested |
| 3 | `jwks_key_policy_auditor.py` | Offline | Audit JWKS JSON files for weak keys, missing `kid`, or unsafe `use`/`alg` | Planned |
| 4 | `oidc_discovery_auditor.py` | Offline/Scoped | Audit `.well-known/openid-configuration` for PKCE, HTTP URLs, weak algs | Planned |
| 5 | `oauth_flow_config_auditor.py` | Offline | Flag implicit/ROPC grant types, wildcard redirect URIs, and missing PKCE | Planned |
| 6 | `oauth_redirect_uri_validator.py` | Offline | Inspect redirect URI allowlists for wildcards, HTTP, or open schemes | Planned |
| 7 | `saml_metadata_auditor.py` | Offline | Safely parse SAML metadata XML (defused) for expiry, SHA-1, HTTP ACS | Planned |
| 8 | `password_policy_auditor.py` | Offline | Evaluate password policy configs against NIST SP 800-63B / OWASP baselines | Planned |
| 9 | `password_hash_config_checker.py` | Offline | Review Argon2/bcrypt/scrypt/PBKDF2 parameters in configs/code | Planned |
| 10 | `session_config_auditor.py` | Offline | Audit framework session settings (Django/Flask/Express/Spring JSON/env) | Planned |
| 11 | `mfa_policy_config_checker.py` | Offline | Check IAM/auth JSON exports for MFA enforcement gaps | Planned |
| 12 | `csrf_middleware_config_auditor.py` | Offline | Audit framework configs for disabled CSRF checks or exempt routes | Planned |
| 13 | `token_ttl_policy_checker.py` | Offline | Check access/refresh token TTL values across auth configuration exports | Planned |
| 14 | `api_key_lifecycle_auditor.py` | Offline | Audit API key inventory CSV/JSON for stale, unscoped, or unrotated keys | Planned |
| 15 | `rbac_policy_matrix_auditor.py` | Offline | Analyze RBAC role-permission JSON for overly broad wildcard grants | Planned |
| 16 | `abac_condition_linter.py` | Offline | Check ABAC/policy JSON conditions for fail-open defaults | Planned |
| 17 | `auth_log_anomaly_summarizer.py` | Offline | Summarize failed-login/lockout telemetry from auth logs (defensive review) | Planned |
| 18 | `passkey_webauthn_config_auditor.py` | Offline | Review WebAuthn RP config JSON for origin/RP ID/userVerification rules | Planned |
| 19 | `basic_auth_usage_detector.py` | Offline | Detect Basic auth configurations in proxy/OpenAPI/code exports | Planned |
| 20 | `logout_revocation_contract_checker.py` | Offline | Review OpenAPI/spec contracts for token revocation and logout endpoints | Planned |

## 6. JavaScript and Frontend Security Analysis (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `js_endpoint_extractor.py` | Offline | Extract and classify API, GraphQL, WebSocket, and auth endpoints from JS/HTML | Tested |
| 2 | `js_dangerous_sink_scanner.py` | Offline | Statically detect DOM sinks (`innerHTML`, `eval`, `document.write`) with context | Planned |
| 3 | `js_postmessage_auditor.py` | Offline | Flag `postMessage` listeners missing origin checks and wildcard senders | Planned |
| 4 | `js_sourcemap_exposure_checker.py` | Offline | Inspect `.map` files and `sourceMappingURL` directives in build output | Planned |
| 5 | `js_storage_usage_auditor.py` | Offline | Flag sensitive key names stored in `localStorage`/`sessionStorage` | Planned |
| 6 | `js_third_party_inventory.py` | Offline | Inventory third-party scripts and CDN dependencies from HTML/JS builds | Planned |
| 7 | `js_secret_config_checker.py` | Offline | Detect client-side env vars (`VITE_`/`REACT_APP_`/`NEXT_PUBLIC_`) carrying secret names | Planned |
| 8 | `js_prototype_pollution_pattern_scan.py` | Offline | Flag unsafe recursive merge/assign patterns in JS source files | Planned |
| 9 | `js_open_redirect_sink_scan.py` | Offline | Flag unvalidated `location.href`/`window.open` assignments from URL params | Planned |
| 10 | `js_csp_inline_inventory.py` | Offline | Inventory inline `<script>` tags and event handlers to aid CSP rollout | Planned |
| 11 | `js_dependency_license_checker.py` | Offline | Audit `package-lock.json` licenses and deprecated flags offline | Planned |
| 12 | `js_npm_script_hook_auditor.py` | Offline | Review `package.json` `preinstall`/`postinstall` lifecycle scripts for risk | Planned |
| 13 | `js_websocket_origin_checker.py` | Offline | Extract WebSocket URLs and check TLS (`wss://`) usage in frontend code | Planned |
| 14 | `js_graphql_query_extractor.py` | Offline | Extract embedded GraphQL operations from JS bundles for schema review | Planned |
| 15 | `html_meta_security_auditor.py` | Offline | Audit HTML `<meta>` tags (CSP, referrer, refresh redirects, viewport) | Planned |

## 7. Cloud and Infrastructure Configuration Auditing (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `dockerfile_security_linter.py` | Offline | Static Dockerfile security linter (root, `:latest`, secrets, curl\|sh) | Tested |
| 2 | `docker_compose_auditor.py` | Offline | Audit `docker-compose.yml` for `privileged`, host net, socket mounts | Planned |
| 3 | `k8s_pod_security_auditor.py` | Offline | Audit Kubernetes YAML against Pod Security Standards (baseline/restricted) | Planned |
| 4 | `k8s_rbac_auditor.py` | Offline | Flag wildcard verbs/resources and cluster-admin bindings in K8s RBAC YAML | Planned |
| 5 | `k8s_network_policy_checker.py` | Offline | Identify namespaces/workloads lacking NetworkPolicy ingress/egress rules | Planned |
| 6 | `k8s_secret_env_auditor.py` | Offline | Check manifests for literal env secrets vs `secretKeyRef`/CSI stores | Planned |
| 7 | `k8s_ingress_tls_auditor.py` | Offline | Verify Ingress specs enforce TLS, secure annotations, and valid hosts | Planned |
| 8 | `helm_values_security_linter.py` | Offline | Scan Helm `values.yaml` for unsafe defaults and plaintext endpoints | Planned |
| 9 | `terraform_s3_policy_auditor.py` | Offline | Flag public ACLs, missing encryption, and wildcard bucket policies in TF | Planned |
| 10 | `terraform_sg_auditor.py` | Offline | Flag `0.0.0.0/0` ingress on admin/DB ports in Terraform configs | Planned |
| 11 | `terraform_iam_policy_auditor.py` | Offline | Audit IAM JSON/TF policies for `*:*` actions and PassRole risks | Planned |
| 12 | `terraform_state_secret_checker.py` | Offline | Check `.tfstate` snapshots offline for sensitive attribute key names (redacted) | Planned |
| 13 | `aws_iam_policy_linter.py` | Offline | Standalone IAM JSON policy auditor with least-privilege findings | Planned |
| 14 | `azure_nsg_export_auditor.py` | Offline | Audit exported Azure NSG rule JSON for broad inbound access | Planned |
| 15 | `gcp_iam_binding_auditor.py` | Offline | Audit exported GCP IAM bindings for `allUsers`/`allAuthenticatedUsers` | Planned |
| 16 | `github_actions_workflow_auditor.py` | Offline | Audit `.github/workflows/*.yml` for unpinned actions, `pull_request_target`, permissions | Planned |
| 17 | `ci_cd_secret_exposure_checker.py` | Offline | Check CI configs for echoed secrets or unsafe untrusted interpolation | Planned |
| 18 | `nginx_security_config_auditor.py` | Offline | Audit `nginx.conf` for `autoindex`, weak TLS, server_tokens, timeouts | Planned |
| 19 | `systemd_unit_hardening_auditor.py` | Offline | Score systemd service files for sandboxing directives (`NoNewPrivileges`, etc.) | Planned |
| 20 | `env_file_hygiene_auditor.py` | Offline | Check `.env.example` / deployment env specs for debug flags and secrets | Planned |

## 8. Source Code, Dependency and Secret Analysis (20)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `secret_pattern_scanner.py` | Offline | Entropy-aware secret scanner with strict redaction and ignore markers | Tested |
| 2 | `dependency_manifest_auditor.py` | Offline | Parse Python/npm manifests, audit pinning, emit OSV batch queries | Tested |
| 3 | `python_ast_security_linter.py` | Offline | AST-based Python checks (`eval`, `exec`, `pickle`, `shell=True`, weak hashes) | Planned |
| 4 | `sql_string_concat_detector.py` | Offline | AST/regex detector for non-parameterized SQL query construction | Planned |
| 5 | `command_exec_pattern_scanner.py` | Offline | Flag unsafe OS command APIs with non-literal args across Python/JS | Planned |
| 6 | `path_traversal_sink_auditor.py` | Offline | Flag unvalidated path joins/opens in web handlers (static AST review) | Planned |
| 7 | `unsafe_deserialization_scanner.py` | Offline | Detect `yaml.load`, `pickle.loads`, `marshal.loads` without safe loaders | Planned |
| 8 | `xml_parser_xxe_config_checker.py` | Offline | Flag stdlib XML parser calls where `defusedxml` is recommended | Planned |
| 9 | `weak_crypto_usage_scanner.py` | Offline | Detect MD5/SHA1/DES/RC4/ECB usage in source code with context notes | Planned |
| 10 | `hardcoded_url_ip_scanner.py` | Offline | Find hardcoded plaintext URLs, internal IPs, and debug endpoints in code | Planned |
| 11 | `debug_mode_config_scanner.py` | Offline | Detect `DEBUG=True`, permissive hosts, and dev flags in repo configs | Planned |
| 12 | `gitignore_secret_hygiene_checker.py` | Offline | Verify `.gitignore` excludes `.env`, key files, and credential stores | Planned |
| 13 | `sbom_cyclonedx_generator.py` | Offline | Generate minimal CycloneDX JSON SBOM from Python/npm manifests | Planned |
| 14 | `sbom_spdx_validator.py` | Offline | Validate SPDX JSON SBOM required fields and package metadata | Planned |
| 15 | `osv_batch_response_triager.py` | Offline | Triage saved OSV `/v1/querybatch` JSON results into prioritized findings | Planned |
| 16 | `lockfile_diff_auditor.py` | Offline | Diff dependency lockfiles to review newly added packages and upgrades | Planned |
| 17 | `typosquat_similarity_checker.py` | Offline | Flag manifest package names closely resembling popular packages (offline list) | Planned |
| 18 | `license_compliance_scanner.py` | Offline | Classify exported dependency license inventories against allow/deny policy | Planned |
| 19 | `tls_verify_disabled_scanner.py` | Offline | Detect `verify=False`, `CERT_NONE`, and `rejectUnauthorized: false` in code | Planned |
| 20 | `log_injection_pattern_checker.py` | Offline | Flag raw request/user inputs formatted into security logs without sanitization | Planned |

## 9. Vulnerability Validation and Evidence Collection (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `finding_deduplicator.py` | Offline | Normalize and deduplicate JSON/SARIF findings preserving provenance | Tested |
| 2 | `evidence_bundle_manifest.py` | Offline | Package sanitized evidence files with SHA-256 checksums and chain-of-custody | Planned |
| 3 | `evidence_integrity_verifier.py` | Offline | Verify evidence bundles against SHA-256 manifest to detect tampering | Planned |
| 4 | `evidence_redactor.py` | Offline | Redact emails, bearer tokens, cookies, and API keys from logs/HAR/JSON | Planned |
| 5 | `sarif_exporter.py` | Offline | Convert SENTINEL-X JSON reports to OASIS SARIF v2.1.0 | Planned |
| 6 | `sarif_validator.py` | Offline | Validate SARIF v2.1.0 structural fields and rule references offline | Planned |
| 7 | `remediation_diff_verifier.py` | Offline | Compare pre-fix vs post-fix scan reports to track resolved/regressed findings | Planned |
| 8 | `false_positive_suppression_manager.py` | Offline | Apply versioned, expiring suppression rules with mandatory rationale | Planned |
| 9 | `finding_confidence_scorer.py` | Offline | Recompute evidence-backed confidence ratings without inflating unverified items | Planned |
| 10 | `reproduction_note_validator.py` | Offline | Lint finding JSON entries for complete scope, steps, impact, and remediation fields | Planned |
| 11 | `http_capture_normalizer.py` | Offline | Normalize raw HTTP req/res captures into redacted JSON evidence objects | Planned |
| 12 | `baseline_regression_gate.py` | Offline | CI gate exiting non-zero only on net-new findings vs approved baseline | Planned |
| 13 | `finding_sla_tracker.py` | Offline | Compute overdue remediation status from finding timestamps and SLA policy | Planned |
| 14 | `synthetic_data_fixture_checker.py` | Offline | Verify test-evidence fixtures contain no real-looking PII or live credentials | Planned |
| 15 | `report_markdown_renderer.py` | Offline | Render deduplicated SENTINEL-X JSON reports into clean Markdown summaries | Planned |

## 10. Security Intelligence, CWE and Risk Analysis (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `cwe_risk_prioritizer.py` | Offline | Enrich findings with curated CWE context and rank priority (optional KEV) | Tested |
| 2 | `cwe_xml_catalog_parser.py` | Offline | Safely parse local MITRE CWE XML catalog dumps (defused) to JSON index | Planned |
| 3 | `capec_mapping_helper.py` | Offline | Map CWE IDs to high-level CAPEC parent categories using local exports | Planned |
| 4 | `nvd_json_feed_filter.py` | Offline | Filter saved NIST NVD API v2 JSON responses by product/severity/date | Planned |
| 5 | `kev_catalog_matcher.py` | Offline | Cross-reference asset CVE inventories against offline CISA KEV JSON | Planned |
| 6 | `epss_csv_enricher.py` | Offline | Enrich CVE lists with EPSS scores from an offline EPSS CSV export | Planned |
| 7 | `owasp_asvs_coverage_mapper.py` | Offline | Map SENTINEL-X findings to OWASP ASVS verification categories | Planned |
| 8 | `owasp_api_top10_mapper.py` | Offline | Roll up API findings by OWASP API Security Top 10 (2023) categories | Planned |
| 9 | `risk_matrix_calculator.py` | Offline | Compute asset-adjusted likelihood × impact risk tiers with rationale | Planned |
| 10 | `cvss_json_summary_stats.py` | Offline | Summarize severity distributions across exported CVE/NVD JSON datasets | Planned |
| 11 | `security_debt_burndown.py` | Offline | Track open/closed finding counts across historical JSON snapshots | Planned |
| 12 | `control_gap_matrix.py` | Offline | Build defensive control coverage matrix from findings vs ASVS/CIS themes | Planned |
| 13 | `advisory_dedup_aggregator.py` | Offline | Merge overlapping NVD/OSV/vendor advisories by CVE/GHSA alias | Planned |
| 14 | `remediation_grouping_planner.py` | Offline | Cluster findings by root-cause fix (e.g., proxy header, dependency bump) | Planned |
| 15 | `executive_metrics_generator.py` | Offline | Compute concise KPI summary JSON (MTTR, verified %, top CWE families) | Planned |

## 11. Original Python Security Utilities (15)

| # | Script | Mode | Purpose | Status |
|---|---|---|---|---|
| 1 | `scope_policy_validator.py` | Offline | Validate `scope.json` policies and test candidate URLs/hosts/categories | Tested |
| 2 | `url_canonicalizer.py` | Offline | Safely canonicalize URLs, decode safe segments, and strip tracking params | Planned |
| 3 | `ip_cidr_toolkit.py` | Offline | Aggregate, subtract, intersect, and classify IP/CIDR lists offline | Planned |
| 4 | `hash_checksum_verifier.py` | Offline | Compute/verify SHA-256/SHA-512 checksum manifests for downloaded artifacts | Planned |
| 5 | `entropy_analyzer.py` | Offline | Compute Shannon entropy and charset stats on strings/files for triage | Planned |
| 6 | `base64_safe_inspector.py` | Offline | Safely decode and classify Base64/Base64url blobs with size limits | Planned |
| 7 | `json_schema_validator_cli.py` | Offline | Validate JSON config/report files against local JSON Schemas | Planned |
| 8 | `yaml_lint_safe.py` | Offline | Parse YAML with `safe_load` only, catching duplicate keys and anchors | Planned |
| 9 | `log_timestamp_normalizer.py` | Offline | Normalize mixed-timezone security logs to sorted UTC ISO-8601 JSONL | Planned |
| 10 | `csv_formula_injection_checker.py` | Offline | Audit exported CSV reports for leading `=`, `+`, `-`, `@` spreadsheet formulas | Planned |
| 11 | `file_magic_mismatch_checker.py` | Offline | Compare file extensions against basic magic-byte signatures | Planned |
| 12 | `symlink_escape_auditor.py` | Offline | Scan local directories for symlinks resolving outside a root boundary | Planned |
| 13 | `archive_zip_slip_inspector.py` | Offline | Inspect `.zip`/`.tar` member paths for traversal or bombs without extracting | Planned |
| 14 | `regex_redos_heuristic_linter.py` | Offline | Flag potentially catastrophic backtracking patterns in regex lists | Planned |
| 15 | `report_bundle_packager.py` | Offline | Bundle reports, inventory snapshots, and manifests cleanly with checksums | Planned |
