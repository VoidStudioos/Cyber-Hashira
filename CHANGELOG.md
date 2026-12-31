# Changelog

All notable changes to the **Cyber Hashira** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Changed
- Polished `README.md` for conciseness and added automated tag-based release workflow (`.github/workflows/release.yml`) with `SHA256SUMS.txt`.

## [1.5.0] - 2026-12-11

### Added
- Workspaces, one-click HackerOne/Bugcrowd/HTML/SARIF reports, HTTPS Proxy Root CA, and 260/260 Gate 6 regression fixtures.

---

## [1.4.0] - 2026-12-11

### 🚀 Added
- **Phase 3 — Web Vulnerability Auditor & Intruder (`engine/vuln_scanner.py`, `engine/intruder.py`):**
  - Safe, ScopeGuard-enforced parameter checks for Reflected XSS canaries, SQLi error signatures, SSRF sinks, IDOR differentials, and CSRF/SameSite posture.
  - Concurrent `§FUZZ§` Intruder engine with built-in and custom wordlists.
- **Phase 4 — Network Port Scanner, Banner Grabber & TLS Inspector (`engine/net_scanner.py`):**
  - Multi-threaded TCP port scanner, non-intrusive service banner reader, and SSL/TLS certificate & cipher suite inspector (`python hashira.py portscan`).
- **Phase 5 — Bug Bounty Utility Studio (`engine/utils_studio.py`):**
  - Offline Base64, Base64URL, URL, Hex, and HTML Entities encoder/decoder.
  - Offline JWT decoder and security posture auditor (`alg=none`, `exp`, `kid`, `jwk/jku`).
  - Cryptographic hash generator (MD5, SHA-1, SHA-256, SHA-512) and hash format identifier.
- **Native Windows Desktop & Automated Installer:**
  - WebView2 native desktop window (`pywebview`), automatic free-port selection, custom icon, and one-click `Install-Cyber-Hashira.bat`.
- **Testing:**
  - Added `tests/test_phases_3_4_5.py` (12/12 PASS) and `tests/test_recon_discovery_engine.py` in CI.
- **Workspaces, One-Click Reports, Proxy Root CA & 260/260 Regression Fixtures:**
  - `engine/workspaces.py`: SQLite-backed multi-workspace scope and finding persistence.
  - `engine/report_builder.py`: One-click HackerOne/Bugcrowd Markdown, HTML, and SARIF v2.1.0 report export.
  - `engine/proxy_ca.py` & `engine/proxy.py`: Local Root CA certificate generation (`/api/proxy/ca.crt`) and toggleable HTTPS MITM inspection.
  - `tests/fixtures/`: Added Gate 6 regression fixtures for all 260 modules (260/260 PASS across all 6 gates).
  - Added `tests/test_workspaces_reports_ca.py`.

---

## [1.3.0] - 2026-11-22

### 🚀 Added
- **Interactive Request Repeater Studio (`engine/repeater.py`):**
  - Full HTTP/HTTPS request crafting, header manipulation, diffing, and latency profiling.
  - ScopeGuard boundary validation preventing unauthorized out-of-scope targets and cloud metadata probes.
  - Persistent session history in `evidence_vault/repeater_history.json` and cryptographic `AuditLog` records.
- **Local HTTP/S Traffic Inspection Proxy (`engine/proxy.py`):**
  - Real-time traffic interception on port 8081 with thread-safe ring buffer and HTTPS CONNECT tunneling.
  - One-click "⚡ Send to Repeater" bridging from captured traffic directly to the Repeater editor.
  - Dedicated CLI command: `python hashira.py proxy [--port 8081]`.
- **Target Reconnaissance & Asset Discovery Studio:**
  - **Web Spider & Link Crawler (`engine/crawler.py`):** Recursive endpoint discovery, HTML form extraction, and query parameter mining.
  - **High-Speed Directory Fuzzer (`engine/fuzzer.py`):** Concurrent multi-threaded path discovery with curated wordlists (sensitive environment files, database backups, admin portals, API schemas).
  - **Technology & Header Fingerprinter (`engine/fingerprint.py`):** Stack detection (Nginx, Apache, PHP, Node.js, Django, WordPress) and defensive security header auditing (HSTS, CSP, X-Frame-Options).
  - CLI integration: `python hashira.py crawl`, `python hashira.py fuzz`, `python hashira.py fingerprint`.
- **Automated Windows Installation Subsystem:**
  - `scripts/install_windows.ps1` & `scripts/uninstall_windows.ps1` for one-click installation into Windows programs, Desktop shortcut, Start Menu shortcut, and System PATH registration.
- **Testing & Continuous Integration:**
  - Added `tests/test_repeater_proxy_engine.py` (10/10 PASS).
  - Added `tests/test_recon_discovery_engine.py` (10/10 PASS).
  - Reached 185 total automated regression and unit tests (185/185 PASS).
  - Updated GitHub Actions CI workflow (`.github/workflows/ci.yml`).

---

## [1.2.0] - 2026-11-16

### 🚀 Added
- **60 New Specialized Security Modules (Reaching 260 Total Modules):**
  - **IoT & Embedded Firmware (6 modules):** `iot-firmware-extractor`, `jtag-uart-pinout-identifier`, `ble-firmware-ota-auditor`, `mqtt-broker-exploit-tester`, `coap-iot-protocol-fuzzer`, `zigbee-zwave-recon`.
  - **ICS & SCADA Security (4 modules):** `modbus-plc-auditor`, `s7comm-siemens-scanner`, `dnp3-outstation-fuzzer`, `opc-ua-security-linter`.
  - **Cloud & Sovereign Infrastructure (10 modules):** `azure-ad-service-principal-auditor`, `gcp-workload-identity-validator`, `oci-iam-policy-linter`, `aws-lambda-runtime-security`, `terraform-drift-detector`, `kubernetes-admission-controller-auditor`, `cilium-ebpf-network-policy-auditor`, `harbor-container-registry-auditor`, `istio-service-mesh-authorization`, `openstack-keystone-policy-checker`.
  - **Identity & Enterprise Directory (4 modules):** `okta-idp-hygiene-auditor`, `ping-identity-federation-auditor`, `azure-entra-conditional-access-auditor`, `active-directory-shadow-admin-finder`.
  - **AI & LLM Adversarial Security (6 modules):** `llm-rag-context-injection-auditor`, `model-inversion-privacy-auditor`, `adversarial-patch-detector`, `ai-agent-sandbox-escape-tester`, `onnx-model-backdoor-scanner`, `huggingface-repo-security-auditor`.
  - **Emerging Tech & Telecom (3 modules):** `5g-telecom-core-security-auditor`, `gnss-gps-spoofing-detector`, `satellite-link-protocol-auditor`.
  - **Web, API & Client Security (6 modules):** `fido2-webauthn-implementation-auditor`, `http-cache-smuggling-auditor`, `quic-tls-handshake-auditor`, `wasm-tamper-memory-protection`, `passkey-credential-binding-auditor`, `jwt-confusion-cross-key-auditor`.
  - **Supply-Chain & Build Security (5 modules):** `slsa-provenance-verifier`, `npm-typosquatting-malware-detector`, `pypi-supply-chain-sentinel`, `docker-bake-multistage-linter`, `gradle-maven-dependency-integrity`.
  - **Purple Team & Detection Engineering (5 modules):** `atomic-red-team-coverage-mapper`, `mitre-attack-navigator-generator`, `threat-hunting-hypothesis-evaluator`, `edr-telemetry-blindspot-detector`, `detection-as-code-rule-validator`.
  - **Compliance & Regulatory Posture (5 modules):** `iso27001-annex-a-posture-auditor`, `soc2-type2-trust-criteria-evaluator`, `hipaa-hitech-security-auditor`, `pci-dss-v4-readiness-scanner`, `nist-sp-800-53-control-assessor`.
  - **Blue Team & Threat Response (6 modules):** `memory-dump-volatility-triager`, `pcap-dns-tunnel-exfiltration-detector`, `windows-event-log-anomaly-detector`, `linux-auditd-syscall-monitor`, `honeypot-telemetry-aggregator`, `compromised-credential-spill-cleaner`.
- **Tool Self-Hardening:**
  - `engine/sandbox.py`: Subprocess execution with environment variable sanitization, POSIX `rlimits` (CPU/memory/file handles), and drop privileges.
  - `engine/audit_log.py`: Append-only cryptographic audit logger with SHA-256 hash chaining for tamper-evident activity tracking.
  - `engine/scopeguard.py`: Kernel-level and subprocess pre-flight target boundary validation.
  - Web panel authentication with `bcrypt` password hashing, sliding-window rate limiter (30 req/min), and CSRF token protection on mutating endpoints.
- **Testing & Quality Assurance:**
  - Extended certification matrix in `tests/test_all_modules_matrix.py` with **Gate 6 (Regression Gate)**.
  - Added automated registry consistency test (`tests/test_registry_consistency.py`).
  - Added bilingual documentation synchronization validator (`tests/test_bilingual_docs_sync.py`).
  - Added GitHub Actions continuous integration workflow (`.github/workflows/ci.yml`).
- **Documentation:**
  - Created `docs/MODULE_DEVELOPER_GUIDE.md` & `docs/MODULE_DEVELOPER_GUIDE.fa.md`.
  - Created `registry/MIGRATIONS.md` & `registry/MIGRATIONS.fa.md`.
  - Created `docs/SANDBOXING.md` & `docs/SANDBOXING.fa.md`.

### 🔄 Changed
- Consolidated module naming alias duplicates:
  - `modules/forensics` renamed to canonical `modules/digital-forensics`.
  - `modules/vulnerability` renamed to canonical `modules/vulnerability-assessment`.
  - Added backwards-compatibility redirection and deprecation notices in `hashira.py` and `ui/web/app.py`.
- Rebuilt distribution packages in `dist/packages/` for all 260 certified modules.
- Updated documentation badges, module counts, and catalogs to 260 across `README.md` and `README.fa.md`.

---

## [1.1.0] - 2026-10-25

### 🚀 Added
- Added 80 modules across API, Cloud, Web3, and Mobile security domains (reaching 200 total modules).
- Implemented 5-gate module verification matrix (`tests/test_all_modules_matrix.py`).
- Standalone multi-platform installers (`scripts/build_installers.py`).
- Full Persian documentation (`README.fa.md`).

---

## [1.0.0] - 2026-10-18

### 🚀 Initial Release
- Unified launcher (`hashira.py`) supporting Web Dashboard, Terminal TUI, and Desktop App (Tauri 2).
- Stdio JSON-RPC modular IPC architecture.
- Core 120 certified modules.
- ScopeGuard authorization boundary enforcement.
- OASIS SARIF v2.1.0 and executive HTML/PDF reporting engine.
