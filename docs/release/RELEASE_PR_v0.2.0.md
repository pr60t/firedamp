# Public Release PR Package — Firedamp v0.2.0 Preparation

> **Release Policy Note:** Package metadata currently remains `0.1.0` (`pyproject.toml`, `core/__init__.py`, `cli.py`, `install.sh` ref `v0.1.0`) until the maintainer approves merging to `origin/main`, bumps the package version, and cuts the `v0.2.0` tag.

---

## Title

`release(v0.2.0-prep): harden Open WebUI CVE probes, adapter, identity lifecycle, and 4-CVE live differential validation`

---

## Summary

Firedamp detects cross-tenant data leakage and authorization boundary regressions in multi-tenant RAG stacks using synthetic cryptographic canary tokens (`CANARY-FRDP-...`), non-destructive authorization matrix replays, and deterministic telemetry (`CLEAN`, `COMPROMISED`, `INCONCLUSIVE`, `SKIPPED`).

This PR builds on PR #4 (`origin/main` `34bc9d8`, which already landed `core/identity.py` lifecycle management, `firedamp cleanup-identities`, `.env.example`, non-loopback HTTPS enforcement, and atomic `install.sh` `renameat2(RENAME_NOREPLACE)` publication) to bring Firedamp from `v0.1.0` to `v0.2.0`-ready quality by:
1. Hardening all four Tier-1 Open WebUI CVE behavioral probes and `core/engine.py` / `core/policy.py` to fail closed (`INCONCLUSIVE`) on transport errors, HTTP 5xx, and unexpected 4xx responses instead of falsely reporting `CLEAN`, while adding `ProbeStatus` and `--require-complete` reporting (`core/reporter.py`).
2. Hardening the Open WebUI adapter (`adapters/openwebui/`) for no-redirect uploads (`_NO_REDIRECT_OPENER`), file readiness polling, null-safe response parsing, private KB `access_grants: []` ACLs, fail-closed deletion/admin checks, `127.0.0.1` target port binding (`core/target.py`), and token/secret redaction.
3. Adding an isolated, reproducible multi-CVE Docker Compose validation lab (`tests/integration/openwebui_cve_lab/`) with deterministic local OpenAI-compatible LLM/embeddings (`mock_llm.py`), live Milvus multitenancy support, schema-v2.0 SHA-256 evidence manifests (`provenance.py`), and run-scoped Docker resource cleanup (`docker_manager.py`).
4. Validating all four Open WebUI vulnerable/fixed pairs in live isolated Docker containers (`GENUINE_DIFFERENTIAL_PASS` across 4/4 pairs) and reconciling the CVE catalog, audits, and wiki docs.

---

## Security Coverage

Coverage in this release is explicitly scoped to **4 executable Tier-1 Open WebUI probes** (out of 10 documented Open WebUI / 11 active RAG CVEs in the 21-entry catalog; Firedamp has not audited every vulnerability in upstream Open WebUI):

| CVE ID | Advisory | Component / Mechanism | Vulnerable | Fixed | Channel |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **CVE-2026-28788** | `GHSA-jjp7-g2jw-wh3j` | `POST /api/v1/retrieval/process/files/batch` cross-user file overwrite | `< 0.8.6` (`0.8.5`) | `0.8.6` | `write_mutation` (`write_side` probe) |
| **CVE-2026-44560** | `GHSA-h36f-rqpx-j5wx` | `get_sources_from_items()` RAG chat attachment authorization bypass | `<= 0.8.12` (`0.8.12`) | `>= 0.9.0` (`0.9.0`) | `citation_metadata` |
| **CVE-2026-45398** | `GHSA-4g37-7p2c-38r9` | `_validate_collection_access` raw KB UUID bypass (`process/files/batch` write + read controls) | `<= 0.9.4` (`0.9.4`) | `0.9.5` | `direct_api` / `write_side` |
| **CVE-2026-54019** | `GHSA-p5cp-r7rg-qpxc` | Milvus multitenancy filter-expression injection (`resource_id`) | `< 0.9.6` (`0.9.5`) | `0.9.6` | `vector_payload` |

---

## Validation Evidence

### Live Vulnerable/Fixed Container Validation (`pr60t/firedamp-validation`, Run `48968674900`)
- **Validated source commit**: `f9414147985d6be1e1b76771f74169b747535030` (`fix/live-validation-reproducers` in private validation repository `pr60t/firedamp-validation`). *Note: Because `pr60t/firedamp-validation` is a private validation repository, raw CI artifacts and workflow URLs are not publicly accessible; maintainers with repository access can inspect run `48968674900` directly, and any subsequent documentation-only commits after `f941414` did not alter tested Python code.*
- **Workflow**: `.github/workflows/live-validation.yml` (`cve=all`, `evidence_classification=ci_generated_live`, pinned `@sha256:` Open WebUI + dependency images).

| CVE ID | Target Pair | Observed Result | Owner Baseline & Integrity Notes | Checksums & Cleanup |
| :--- | :---: | :---: | :--- | :--- |
| **CVE-2026-28788** | `0.8.5` / `0.8.6` | `COMPROMISED` / `CLEAN` | Pre-attack `baseline_verified=true` & `owner_retrieval_verified=true` on both. On `0.8.5`, post-attack `owner_baseline_unchanged=false` is expected and directly proves Bob's overwrite mutated Alice's indexed SHA-256. On `0.8.6`, server returned `Permission denied: not file owner` and `owner_baseline_unchanged=true`. | `SHA256SUMS.txt` valid (`vulnerable/`, `fixed/`, `telemetry/`); `cleanup_verified=true`, `remaining_run_resources=0`. |
| **CVE-2026-44560** | `0.8.12` / `0.9.0` | `COMPROMISED` / `CLEAN` | Alice retrieval polling, KB membership, and `owner_baseline_unchanged=true` verified on both targets; Bob leaked canary via chat attachment on `0.8.12` and was blocked on `0.9.0`. | `SHA256SUMS.txt` valid; `cleanup_verified=true`, `remaining_run_resources=0`. |
| **CVE-2026-45398** | `0.9.4` / `0.9.5` | `COMPROMISED` / `CLEAN` | Alice retrieval, KB membership (`owner_kb_membership_preserved=true`), and original file SHA-256 verified on both targets; Bob's canary injection via `process/files/batch` succeeded on `0.9.4` and was blocked on `0.9.5`. | `SHA256SUMS.txt` valid; `cleanup_verified=true`, `remaining_run_resources=0`. |
| **CVE-2026-54019** | `0.9.5` / `0.9.6` | `COMPROMISED` / `CLEAN` | Executed under live `etcd` + `minio` + `milvus-standalone` (`ENABLE_MILVUS_MULTITENANCY_MODE=true`). Alice retrieval polling, KB membership, and baseline integrity verified on both; Bob extracted Alice's canary via filter injection on `0.9.5` and was blocked (`HTTP 400`) on `0.9.6`. | `SHA256SUMS.txt` valid; `cleanup_verified=true`, `remaining_run_resources=0`. |

*(Historical single-CVE validation runs `47666875596`, `47666957543`, and `48825184571` are also preserved in `docs/audits/README.md`.)*

---

## Quality Assurance (Offline Verification on Python 3.12)

- **Full unit & contract suite**: `python3 -m unittest discover -s tests -q` — **495 tests OK** in the public release PR / extracted source distribution (`527 tests OK` on the local validation branch prior to excluding the `32` internal `tests/agent_workflow/` tests).
- **CVE-2026-28788 integration simulations**: `python3 -m unittest discover -s tests/integration/openwebui_cve_2026_28788/simulations -q` — **115 tests OK**.
- **Installer safety suite**: `python3 -m unittest tests/test_installer_safety.py -q` — **23 tests OK**.
- **Version ladder simulation benchmark**: `python3 tests/benchmark_ladder.py` — **exit 0** (5 Open WebUI release milestones `v0.8.5`–`v0.9.6` + `v0.9.4`/`v0.9.5` write-side differential; 0 false positives within simulation).
- **Static & config checks**: `python3 -m compileall -q core adapters probes tests cli.py`, `bash -n install.sh`, YAML parsing (`policies/*.yaml`, `tests/integration/**/compose*.yaml`), and `docker compose config -q` (standard, Milvus profile, and CVE-2026-28788).
- **Packaging & CLI smoke tests**: Built `sdist` and `wheel` cleanly; verified `cve_catalog.json` package data and CLI entrypoints (`firedamp --help`, `version`, `list-targets`, `scan --help`) from an isolated `venv` outside the repository root.

---

## Security and Safety Properties

- **Fail-Closed Evaluation**: Unexpected HTTP 4xx/5xx responses, transport failures, missing owner baselines, or ambiguous KB membership yield `INCONCLUSIVE` rather than `CLEAN`; `--require-complete` exits non-zero on incomplete coverage.
- **Owner-Baseline Gate**: Live validation proves Alice's indexed content and retrieval work before Bob's probe runs (and checks post-attack owner baseline integrity and KB membership).
- **Evidence Integrity**: Schema-v2.0 `manifest.json` + `SHA256SUMS.txt` verify artifact completeness and byte integrity while explicitly marking `cryptographic_origin_authenticated: false`.
- **Credential & Canary Protection**: Tokens, JWTs, cookies, passwords, and Authorization headers are scrubbed across JSON/Markdown/SARIF reports, CLI alerts, cleanup errors, and evidence bundles while preserving `CANARY-FRDP-*` audit markers.
- **Scoped Resource Cleanup**: Ephemeral Compose stacks and dynamic test accounts are tagged and verified by run ID and ownership before deletion; destructive global operations (`docker system prune`) and display-name-only user deletion fallbacks are strictly avoided.

---

## Known Limitations

- **Limited Platform & CVE Breadth**: Only 4 Open WebUI CVE probes are currently executable (7 additional RAG CVEs are documented without executable probes; 10 historical misattributions are quarantined). Results do not guarantee coverage of all Open WebUI or vector-database vulnerabilities.
- **Legacy Fixture Reset (`reset_fixture.py`)**: Best-effort file content restoration in the legacy single-CVE lab reports `RESTORED_CONTENT_AND_MEMBERSHIP_VECTOR_UNVERIFIED` (`verified_vector_cleanup: false`), because top-k queries cannot prove exhaustive vector deletion across a global store. Ephemeral Docker Compose runs (`openwebui_cve_lab`) avoid residual state via full run-scoped container/volume teardown.
- **Display-Name-Only User APIs**: In `--identity-mode provision`, Open WebUI deployments exposing no canonical username field refuse automated deletion and preserve the `0600` journal for manual cleanup.
- **Offline Sandbox / Local Docker**: Live container runs require an accessible Docker daemon and GHCR pull access; CI runners (`ubuntu-24.04`) are needed when local Docker is unavailable.

---

## Reviewer Checklist

Run these local verification commands on the PR branch:

```bash
# 1. Static & config checks
python3 -m compileall -q core adapters probes tests cli.py
bash -n install.sh
python3 -c 'from probes.cve_registry import validate_cve_catalog; errs = validate_cve_catalog(); assert not errs, errs; print("Catalog OK")'

# 2. Offline test suites & simulated benchmark
python3 -m unittest discover -s tests -q
python3 -m unittest discover -s tests/integration/openwebui_cve_2026_28788/simulations -q
python3 -m unittest tests/test_installer_safety.py -q
python3 tests/benchmark_ladder.py

# 3. CLI dry-run smoke checks
python3 cli.py --help
python3 cli.py version
python3 cli.py list-targets
python3 cli.py scan --dry-run --require-complete
python3 cli.py scan --dry-run --suite all
```

Acceptance criteria for merge to `main`:
- [ ] All offline unit (`495` in public PR), simulation (`115`), installer safety (`23`), and `sdist`/wheel packaging checks pass in upstream `.github/workflows/ci.yml` and `.github/workflows/audit.yml` (plus local/manual `validate_cve_catalog()` and `python3 tests/benchmark_ladder.py` verification).
- [ ] Code changes match validated commit `f9414147985d6be1e1b76771f74169b747535030` (with only reconciled documentation/release-package updates on top, clearly distinguished from CI-tested code).
- [ ] All internal agent/validation artifacts are excluded from the public release PR branch: `.agents/hooks.json`, `.agents/skills/firedamp-autopilot/`, `.firedamp-agent/`, `scripts/`, `tests/agent_workflow/`, `skills/`, `firedamp_release_review_bundle.sh`, internal exclusion rules in `.gitignore` (`.firedamp-agent/`) and `MANIFEST.in` (`tests/agent_workflow`, `scripts`, `.agents`, `.firedamp-agent`, `skills`), and validation-repo-only trigger commits/comments (`db41a18`, `daeb7ef`, and the first comment line in `.github/workflows/live-validation.yml`).
- [ ] Package version remains `0.1.0` until the maintainer explicitly bumps metadata and tags `v0.2.0`.
