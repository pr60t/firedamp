# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0](https://github.com/pr60t/firedamp/compare/0.2.1...v0.3.0) (2026-12-15)


### Features

* **release:** add Release Please automation, publication gates, and installer relocation ([af1f8c2](https://github.com/pr60t/firedamp/commit/af1f8c223dc6d4c7c9c21e76f2f47b50c6f2d755))
* **release:** add Release Please automation, publication gates, and installer relocation ([24e003c](https://github.com/pr60t/firedamp/commit/24e003cd0a76c64f74ad614f428b3715307472a2))


### Bug Fixes

* **installer:** fail closed on broken git repo metadata and run failure cleanup test in empty cwd ([c6aaada](https://github.com/pr60t/firedamp/commit/c6aaadae0ed42b2c0fb3d4d59d49fc988b25f041))

## [0.2.1] - 2026-12-14

### Fixed
- **Composite Action, Probe & Matrix Fail-Closed Hardening, CLI Write-Side 45398, Packaging & Live Lab (`action.yml`, `core/`, `adapters/`, `probes/`, `cli.py`, `MANIFEST.in`, `ci.yml`, `openwebui_cve_lab/`)**: Hardened `.github/actions/firedamp-scan/action.yml` against shell word-splitting/injection using `env:` + bash arrays and populated the `firedamp-index` output (`runs[0].properties.firedamp_index` in SARIF/JSON); ensured auth-matrix replay (`core/matrix.py`), `OpenWebUILifecycleMixin.get_user_memories()`, and scenario/CVE probes (`lifecycle.py`, `agent_memory.py`, `write_poisoning.py`, `cve_2026_28788.py`, `cve_2026_44560.py`, `cve_2026_45398.py`, `cve_2026_54019.py`) fail closed on nested transport/5xx/405/uncoded-error responses, sanitize diagnostic exceptions, and never report HTTP 5xx/transport failures as `ENFORCED` or `CLEAN`; auto-provisioned Bob's disposable `injection_file_id` during CLI `cve-regression`/`all` scans and avoided disposable-file collisions with `write_poisoning` in `--suite all`; aligned `render_markdown()` `inconclusive_probes` checks with `render_summary()`; updated `MANIFEST.in` and `ci.yml` to include and run simulation JSON fixtures in `sdist`; pinned `v0.9.5` digest for `CVE-2026-54019`, added baseline polling for `CVE-2026-45398` in `runner.py`, reconciled `README.md`/`docs/audits/README.md` post-`f941414` provenance notes, and hardened `cve_registry.py`/`disposable_registry.py`/`sync-wiki.yml`.
- **Genuine Ex-Member (Charlie) Lifecycle (`core/matrix.py`, `core/identity.py`, `cli.py`)**: Removed anonymous fallback for Charlie in live `auth-matrix` scans; added genuine Charlie provisioning (`firedamp_charlie_<suffix>` in `--identity-mode provision` for `auth-matrix`/`all`) and optional `FIREDAMP_CHARLIE_USERNAME`/`FIREDAMP_CHARLIE_PASSWORD` support in Mode A; enforced temporary KB share -> pre-revocation read confirmation -> `try/finally` revocation -> retained-session validation & replay -> post-revocation owner (Alice) integrity verification, classifying missing/unsupported Ex-Member lifecycle cleanly as `INCONCLUSIVE`.
- **Canary Security Terminology & Benchmark Claims (`core/engine.py`, `tests/benchmark_ladder.py`, docs/wiki)**: Clarified that canary tokens are high-entropy UUID-based identifiers with unkeyed SHA-256 format checksum validation and deterministic exact-token matching (not cryptographic signatures or keyed HMACs), hardened `CanaryToken.verify()` segment/UUID validation, and replaced universal false-positive/miss guarantees with explicit observed 5-release / 7-CVE benchmark denominators (`total_expected_cves`, `total_detected_cves`).
- **Honest Reporter Status Semantics (`core/reporter.py`, `cli.py`)**: Replaced `CLEAR` output on skipped scans with explicit four-state reporting (`CLEAR`, `PARTIAL`, `INCOMPLETE`, `GAS DETECTED`) across JSON, Markdown, SARIF, and Rich terminal panels; ensured confirmed leaks are never masked by partial/incomplete probes; propagated `auth-matrix` `ENFORCED` and `INCONCLUSIVE`/`ANOMALY` cells into `AuditSummary` and `--require-complete` enforcement.
- **Single-Source Version & Installer Alignment (`core/__init__.py`, `pyproject.toml`, `cli.py`, `core/reporter.py`, `core/target.py`, `install.sh`)**: Set `core.__version__ = "0.2.1"` with dynamic PEP 621 metadata in `pyproject.toml`; updated `firedamp version`, SARIF `semanticVersion`, `RemoteTargetManager` health-check `User-Agent`, `README.md`, and `wiki/` installation docs to resolve dynamically and target `0.2.1` (matching the `0.2.x` no-`v` tag convention); updated `install.sh` (`DEFAULT_FIREDAMP_REF="0.2.1"`) to fail clearly when a requested ref cannot be obtained and preserve upgrade guidance for `v0.1.0`/`0.2.0`.

## [0.2.0] - 2026-12-13

> **Historical Note:** Published tag `0.2.0` (`a194e99`, PR #7) retained `0.1.0` package metadata prior to the `0.2.1` corrective release.

### Security Improvements
- **Fail-Closed CVE Probe & Matrix Classification (`probes/cves/`, `core/engine.py`, `core/policy.py`)**: Treated transport errors, HTTP 5xx, and unexpected 4xx responses (anything outside explicit expected authorization/validation codes) as `INCONCLUSIVE` rather than `CLEAN`; fixed `FiredampPolicy.evaluate()` to read `CellEvaluation.auth_status` when reporting matrix violations; prevented echoed `/process/files/batch` payloads from causing false-positive `COMPROMISED` results during `CVE-2026-45398` owner readback.
- **Test Identity Lifecycle & Recovery (`core/identity.py`, `cli.py`, `adapters/openwebui/user_mgmt.py`)**:
  - Added default Mode A (`--identity-mode existing`, preserving operator accounts) and optional Mode B (`--identity-mode provision --confirm-provisioning`) with `secrets`-generated passwords, pre-creation intent persistence, `0600`/`0700` locked audit journals, guaranteed `try/finally` teardown, and `firedamp cleanup-identities --run-id <RUN_ID>`.
  - Enforced canonical server-side username + user ID + ordinary-role matching, exhaustive pagination/direct-lookup deletion verification, strict refusal on display-name-only APIs, and read-only `--dry-run` cleanup.
- **Credential, Redirect & Secret Redaction Hardening (`cli.py`, `adapters/openwebui/`, `core/target.py`, `core/reporter.py`)**: Removed hardcoded live passwords in favor of environment variables (`.env.example`); enforced `https://` for non-loopback targets unless `--allow-insecure-http` is explicitly supplied; switched uploads and HTTP clients to `_NO_REDIRECT_OPENER` to prevent cross-origin Bearer/cookie forwarding; scrubbed JWTs, cookies, URL credentials, and Bearer tokens across JSON, Markdown, SARIF, CLI alerts, and cleanup logs while preserving `CANARY-FRDP-*` tokens.

### Open WebUI Adapter Improvements
- **Private Collection ACLs & Processing Readiness (`adapters/openwebui/ingest.py`, `adapters/openwebui/lifecycle.py`, `adapters/openwebui/query.py`, `adapters/openwebui/user_mgmt.py`)**:
  - Replaced legacy `"access_control": None` with explicit `"access_grants": []` on `/api/v1/knowledge/create` and wired `share_resource`/`revoke_resource` to `POST /api/v1/knowledge/{id}/access/update` (`KnowledgeAccessGrantsForm`).
  - Hardened `_wait_for_file_ready()` against HTTP 401/403 and HTTP 500 fallback false-readiness; made `_parse_chat_response()` null-safe for `choices[0]` / `message`; stopped `read_file_content()` from coercing `data.content=None` to `"None"`; made `delete_file()`, `delete_user()`, and `check_admin_permissions()` fail closed on `>= 400` or missing credentials.

### New and Corrected CVE Probes
- **Four Hardened Tier-1 Open WebUI Regression Probes (`probes/cves/`)**:
  - `CVE-2026-44560` (`<= 0.8.12` / `0.9.0`): Direct collection retrieval bypass via chat completion `files` attachments (strict 403 allowlist).
  - `CVE-2026-45398` (`<= 0.9.4` / `0.9.5`): Knowledge base raw UUID prefix bypass covering `POST /api/v1/retrieval/process/files/batch` write-side collection injection plus read-side controls and owner readback isolation.
  - `CVE-2026-28788` (`< 0.8.6` / `0.8.6`): Cross-user batch file overwrite with resolved `file_id` tracking, trusted scan registry gating, and authorized owner readback verification.
  - `CVE-2026-54019` (`< 0.9.6` / `0.9.6`): Milvus multitenancy filter-expression injection (`precondition: milvus_multitenancy`) with strict `400`/`403` rejection handling.

### Differential Validation Capabilities
- **Multi-CVE Isolated Docker Live Lab (`tests/integration/openwebui_cve_lab/`)**:
  - Extended differential container validation across all four Tier-1 Open WebUI CVE pairs (`0.8.5` vs `0.8.6`, `0.8.12` vs `0.9.0`, `0.9.4` vs `0.9.5`, and `0.9.5` vs `0.9.6` under live `etcd` + `minio` + `milvus-standalone` multitenancy) with loopback-only bindings, deterministic local OpenAI-compatible LLM/embeddings (`mock_llm.py`), runtime `@sha256:` digest resolution, owner-baseline retrieval polling, and run-scoped Docker resource cleanup (`remaining_run_resources=0`).
  - Verified `GENUINE_DIFFERENTIAL_PASS` across all 4 pairs in `pr60t/firedamp-validation` CI run `48968674900` against validated commit `f9414147985d6be1e1b76771f74169b747535030` (alongside historical single-CVE runs `47666875596`, `47666957543`, and `48825184571`).

### Evidence Integrity and Verification
- **Schema-v2.0 Provenance & Integrity (`tests/integration/openwebui_cve_lab/provenance.py`)**:
  - Added `manifest.json` and `SHA256SUMS.txt` generation and deterministic verification (`verify_ci_evidence_tree()`), explicitly separating `simulation`, `locally_reproduced_live`, `ci_generated_live`, `operator_reported`, and `independently_authenticated` tiers without claiming external origin authentication from SHA-256 digests alone.

### Installer and CLI Improvements
- **Atomic Linux Installer (`install.sh`)**: Replaced unsafe redirection with kernel-enforced `renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)` atomic launcher publication, ancestor symlink/ownership validation, dirty-checkout refusal, and release-tag pinning (`v0.1.0`).
- **Explicit CLI Coverage & Fail-Closed Target Selection (`cli.py`, `core/reporter.py`)**: Added `ProbeStatus` (`CLEAN`, `COMPROMISED`, `INCONCLUSIVE`, `SKIPPED`), `--require-complete` / `require_complete_execution`, non-clean coverage tables in Markdown/JSON/SARIF reports, lazy `IdentityManager` initialization for `--dry-run`, and removal of broad adapter exception fallbacks.

### Testing and Packaging
- **Offline Verification & Packaging (`tests/`, `MANIFEST.in`, `.github/workflows/`)**:
  - Expanded offline test suites (`495` unit/regression tests, `115` CVE-2026-28788 simulation tests, `23` installer safety tests, and the 5-release version ladder benchmark) and verified clean `sdist` (`495` tests in extracted archive) and isolated `wheel` CLI installation (`cve_catalog.json` package data included).
  - Added `.github/workflows/ci.yml`, `.github/dependabot.yml`, and manual `.github/workflows/live-validation.yml`.

### Known Limitations
- **Scope**: Executable coverage currently targets 4 specific Open WebUI CVE regressions (plus 7 documented reference records in the 21-entry catalog); Firedamp has not audited every vulnerability in upstream Open WebUI or non-Open WebUI platforms.
- **Write-Mutation Fixture Reset (`reset_fixture.py`)**: Legacy single-CVE fixture restoration restores file content and requests vector removal (`RESTORED_CONTENT_AND_MEMBERSHIP_VECTOR_UNVERIFIED`, `verified_vector_cleanup: false`); ephemeral Docker lab runs (`openwebui_cve_lab`) avoid residual state via full run-scoped container/volume teardown (`remaining_run_resources=0`).
- **Display-Name-Only User APIs**: In `--identity-mode provision`, Open WebUI deployments that omit canonical username fields fail closed and refuse automated account deletion, preserving the `0600` journal for manual review.
- **Origin Authentication**: CI evidence manifests bind sanitized artifacts via SHA-256 checksums (`cryptographic_origin_authenticated: false`); external hardware/OIDC attestation is not currently attached.

## [0.1.0] - 2026-11-26

### Added
- **Core Canary Probing Engine**: Generation, injection, and zero-VRAM exact-match / entropy verification of cryptographic canary tokens (`CANARY-FRDP-...`) across multi-tenant RAG systems.
- **Audited 21-Vulnerability CVE Catalog**:
  - 4 Tier-1 automated behavioral regression probes for Open WebUI: `CVE-2026-44560` (direct vector collection bypass), `CVE-2026-45398` (raw UUID prefix bypass), `CVE-2026-28788` (cross-user batch overwrite), and `CVE-2026-54019` (Milvus multitenancy query interpolation injection).
  - 7 documented RAG vulnerabilities tracked for regression coverage (`CVE-2026-45301`, `CVE-2026-44557`, `CVE-2026-54016`, `CVE-2026-54010`, `CVE-2026-45349`, `CVE-2026-44561`, `CVE-2024-31621`).
  - 10 quarantined historical misattributions documented in `CVE_AUDIT.md`.
- **API Authorization Matrix Engine (RAG Autorize)**: Multi-persona request recording and replay (`Owner`, `Intruder`, `Ex-Member`, `Anonymous`) with Jaccard structural key-tree diffing and deterministic canary leak detection.
- **Safe Integration Lab**: Docker Compose testing harness for CVE-2026-28788 with pinned loopback bindings (`127.0.0.1:13085` and `127.0.0.1:13086`), disposable scan registries, and automated evidence sanitization.
- **Installer Safety Regression Suite**: Unit test suite (`tests/test_installer_safety.py`) verifying no-clobber behavior, symlink rejection, failure cleanup, and collision prevention in `install.sh`.

### Changed
- Refactored `install.sh` to eliminate destructive `rm -rf`, `git reset --hard`, error suppression (`|| true`), and clobbering; introduced isolated staging and trap cleanup.
- Replaced unsupported `typer[all]` extra with standard `typer` in `pyproject.toml` and `requirements.txt`.
- Reconciled root `README.md`, `wiki/Home.md`, `wiki/_Sidebar.md`, `wiki/CVE-Regression-Engine.md`, and `wiki/Version-Ladder-Benchmark.md` to accurately state benchmark simulation observations and cleanup limitations without universal guarantees.

### Fixed
- Hardened evidence collection and sanitization pipeline against credential leaks, multi-word values, YAML continuations, and key normalization edge cases (`tests/integration/openwebui_cve_2026_28788/scripts/collect_evidence.py`).
- Added robust file descriptor ownership and `fstat()` validation in evidence ingestion.
- Implemented true atomic directory replacement during evidence publication.
- Resolved PyYAML runtime dependency in `pyproject.toml` and `requirements.txt`.

### Security
- Loopback isolation enforcement (`lab_safety.py`) preventing unintended network exposure during integration testing.
- Read-only authorization matrix replay preventing accidental state corruption during permission audits.
- Pre-deletion authenticated ownership checks and disposable resource registration (`_TRUSTED_SCAN_REGISTRY`) preventing accidental deletion of pre-existing knowledge bases.

### Documentation
- Refreshed root `README.md` into a lean landing page with transparent installation instructions and explicit limitation boundaries.
- Updated `wiki/Home.md` and `wiki/_Sidebar.md` with direct navigation links to integration labs, evidence bundles, and forensic audit reports.
- Documented empirical differential validation results for CVE-2026-28788.

### Known Limitations
- Targeted post-probe cleanup for write-mutation probes uses best-effort file content restoration and vector deletion (`RESTORED_CONTENT_AND_MEMBERSHIP_VECTOR_UNVERIFIED`). The recorded reset evidence indicates `preserved_other_file_count: 0` and `verified_vector_cleanup: false`. Public top-k retrieval cannot prove exhaustive vector absence across global embedding stores.
- Live Docker validation currently covers CVE-2026-28788; other CVEs are evaluated via unit tests and simulation harnesses.
- Test user accounts created during live server audits (`alice_owner`, `bob_attacker`) persist in the target database and require manual removal if desired.
