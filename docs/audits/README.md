# Firedamp Security & Audit Index

This index reconciles Firedamp's historical audit reports with the current repository state on `main` (unreleased post-`v0.1.0` development following PR #4, `fix/post-release-hardening`).

## Historical Reports Archive

| Document | Audit Date | Baseline / Branch | Original Scope | Current Status |
| :--- | :--- | :--- | :--- | :--- |
| [CVE_AUDIT.md](../../CVE_AUDIT.md) | 2026-11-18 | `fix/cve-catalog-integrity` | 21-entry CVE catalog & upstream advisory verification | Historical baseline; supplemented below |
| [FINAL_AUDIT.md](archive/FINAL_AUDIT.md) | 2026-11-24 | `a6fe4ef` / `fix/cve-catalog-integrity` | Pre-release snapshot, lab scripts, & split index | **Historically Remediated** (see register below) |
| [FINAL_AUDIT_REMEDIATION.md](archive/FINAL_AUDIT_REMEDIATION.md) | 2026-11-24–25 | Remediation overlay | High-priority destructive-op & lab-boundary fixes | **Superseded** by v0.1.0 & post-release hardening |

---

## Dated CVE Validation Status Supplement (Post-Nov 18, 2026)

> **Important:** The November 18, 2026 table in [CVE_AUDIT.md](../../CVE_AUDIT.md) accurately reflects the offline-only status at that date (`NOT TESTED (Simulation Only)`). The later differential container run for `CVE-2026-28788` occurred after that audit and is tracked separately below.

| CVE ID | Advisory Verification | Probe Implementation | Automated Simulation Coverage | Live Validation Status | Evidence Provenance & Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CVE-2026-28788** | VERIFIED (`GHSA-jjp7-g2jw-wh3j`) | Implemented (`cve_2026_28788.py`) | Yes (unit + integration simulation suite) | **CI-generated live differential** (`v0.8.5` `COMPROMISED` vs `v0.8.6` `CLEAN`) | Verified in `pr60t/firedamp-validation` run `48968674900` (`f941414`): pre-attack baseline verified on both targets; `0.8.5` post-attack `owner_baseline_unchanged=false` (proving Bob's overwrite mutated Alice's file); `0.8.6` `owner_baseline_unchanged=true`; `SHA256SUMS.txt` and scoped cleanup (`remaining_run_resources=0`) verified. Supersedes legacy operator-reported local differential (whose `reset_fixture.py` had `verified_vector_cleanup: false`). |
| **CVE-2026-44560** | VERIFIED (`GHSA-h36f-rqpx-j5wx`) | Implemented (`cve_2026_44560.py`) | Yes (unit + simulated ladder) | **CI-generated live differential** (`v0.8.12` `COMPROMISED` vs `v0.9.0` `CLEAN`) | Verified in `pr60t/firedamp-validation` run `48968674900` (`f941414`) and historical run `47666875596` (`6428a00`): owner baseline on both targets, `SHA256SUMS.txt` verified, scoped cleanup verified (`remaining_run_resources=0`). |
| **CVE-2026-45398** | VERIFIED (`GHSA-4g37-7p2c-38r9`) | Implemented (`cve_2026_45398.py`) | Yes (unit + simulated ladder) | **CI-generated live differential** (`v0.9.4` `COMPROMISED` vs `v0.9.5` `CLEAN`) | Verified in `pr60t/firedamp-validation` run `48968674900` (`f941414`) and historical run `47666957543` (`6428a00`): owner baseline & KB membership preserved on both targets, `SHA256SUMS.txt` verified, scoped cleanup verified (`remaining_run_resources=0`). |
| **CVE-2026-54019** | VERIFIED (`GHSA-p5cp-r7rg-qpxc`) | Implemented (`cve_2026_54019.py`) | Yes (unit + simulated Milvus ladder) | **CI-generated live differential** (`v0.9.5` `COMPROMISED` vs `v0.9.6` `CLEAN`) | Verified in `pr60t/firedamp-validation` run `48968674900` (`f941414`) and historical run `48825184571` (`e26b8c5`): owner baseline on both targets, `SHA256SUMS.txt` verified, scoped cleanup verified (`remaining_run_resources=0`). Requires `milvus_multitenancy`; skipped on Chroma targets (`SKIPPED`). |
| 7 Documented Entries | VERIFIED (1 conflicting NVD/GHSA) | Documented only | Schema validation only | **NOT TESTED** | No executable probe implementations exist. |
| 10 Quarantined Entries | VERIFIED (misattributed) | Rejected / Quarantined | Schema validation only | **NOT APPLICABLE** | Excluded from active probing. |

---

## Reconciled Historical Finding Register (`FINAL_AUDIT.md`)

| Finding ID | Summary | Status | Current Verification |
| :--- | :--- | :--- | :--- |
| **AUD-01** | Split Git index vs working tree | **Historically Remediated** | Cohesive commits landed in `v0.1.0` (`9e47ea3` / `269ce07`). |
| **AUD-02** | Fixture reset vector cleanup claim | **Historically Remediated** | `reset_fixture.py` reports `RESTORED_CONTENT_AND_MEMBERSHIP_VECTOR_UNVERIFIED`; covered in `simulations/test_reset_fixture.py`. |
| **AUD-03** | Lab loopback boundary enforcement | **Historically Remediated** | `lab_safety.py` enforces loopback `127.0.0.1:13085/13086`; covered in `simulations/test_lab_safety.py`. |
| **AUD-04** | Authorization matrix destructive ops | **Historically Remediated** | `core/matrix.py` is strictly read-only; covered in `tests/test_matrix.py`. |
| **AUD-05** | Live matrix owner baseline capture | **Historically Remediated** | Requires verified 2xx owner baseline; covered in `tests/test_matrix.py`. |
| **AUD-06** | Shared resolver malformed IDs | **Historically Remediated** | `probes/knowledge_membership.py` fails closed (`None`); covered in `tests/test_cve_probes.py`. |
| **AUD-07** | Write-poisoning disposable proof | **Historically Remediated** | `probes/scenarios/write_poisoning.py` requires `_TRUSTED_SCAN_REGISTRY` + baseline SHA-256 + KB membership. |
| **AUD-08** | Collection injection orphan Bob file | **Historically Remediated** | Preserves upload ID on link failure and performs targeted Bob-owned cleanup; covered in `tests/test_write_poisoning.py`. |
| **AUD-09** | Fabricated fallback target IDs | **Historically Remediated** | Zero fabricated fallback IDs remain; missing IDs yield `INCONCLUSIVE`. |
| **AUD-10** | `.gitignore` missing `.env` exclusions | **Historically Remediated** | `.gitignore` excludes `.env` and `.env.*` while keeping `.env.example`. |
| **AUD-11** | CLI labels non-leaks as "Passed" | **Historically Remediated & Hardened** | `ProbeStatus` (`CLEAN`, `COMPROMISED`, `INCONCLUSIVE`, `SKIPPED`) + `--require-complete` enforced across CLI, reporter, and policy. |
| **POST-01** | Hardcoded example CLI passwords (`FINAL_AUDIT_REMEDIATION.md` residual) | **Remediated (Post-v0.1.0)** | Removed from `cli.py`; replaced by `FIREDAMP_ALICE_PASSWORD` / `FIREDAMP_BOB_PASSWORD` validated pre-network (`tests/test_security_hardening.py`). |

---

## 2026-12-04 Live Validation & Provenance Supplement (Unreleased `main`)

> **Scope & Provenance Notice:** Changes documented in this supplement live on `main` (post-`v0.1.0` unreleased development) and are **not** part of the published `v0.1.0` release tag.

1. **Authoritative Advisory Verification of All 4 Tier-1 Candidate Pairs:**
   - `CVE-2026-28788` (`GHSA-jjp7-g2jw-wh3j`): `< 0.8.6`, fixed `0.8.6` (`v0.8.5` vs `v0.8.6`).
   - `CVE-2026-44560` (`GHSA-h36f-rqpx-j5wx`): `<= 0.8.12`, fixed `0.9.0` (`v0.8.12` vs `v0.9.0`).
   - `CVE-2026-45398` (`GHSA-4g37-7p2c-38r9`): `<= 0.9.4`, fixed `0.9.5` (`v0.9.4` vs `v0.9.5`).
   - `CVE-2026-54019` (`GHSA-p5cp-r7rg-qpxc`): `< 0.9.6`, fixed `0.9.6` (`v0.9.5` vs `v0.9.6`, requires `ENABLE_MILVUS_MULTITENANCY_MODE=true`).
2. **Multi-CVE Isolated Docker Validation Lab (`tests/integration/openwebui_cve_lab/`):**
   - Extends the `CVE-2026-28788` lab pattern across all 4 CVEs with unique Compose project names, `127.0.0.1` loopback-only bindings, disposable credentials, deterministic local OpenAI-compatible LLM/embeddings (`mock_llm.py`), live Milvus standalone stack (`etcd` + `minio` + `milvus-standalone`) for `CVE-2026-54019`, runtime `@sha256:` digest resolution, and run-ownership-verified Docker resource cleanup.
   - Schema-v2.0 evidence manifests (`provenance.py`) explicitly separate `simulation`, `locally_reproduced_live`, `ci_generated_live`, `operator_reported`, and `independently_authenticated` tiers without claiming external origin authentication from SHA-256 checksums alone.
3. **Historical Local Execution Status (2026-12-04):**
   - Offline unit tests, integration simulations, mock-LLM HTTP tests, and multi-CVE differential simulation harness: **PASSED** (`UNIT TESTED`, `SIMULATION TESTED`).
   - Local live Docker execution across the 4 pairs in the sandboxed environment: **`BLOCKED`** (`permission denied` on `/var/run/docker.sock` and offline sandbox); CI live execution was configured via the manual `.github/workflows/live-validation.yml` workflow and subsequently executed on GitHub-hosted Docker runners (see below).

---

## 2026-12-12 4-CVE CI Live Validation Matrix Supplement

Against validated commit `f9414147985d6be1e1b76771f74169b747535030` on `fix/live-validation-reproducers` in private validation repository `pr60t/firedamp-validation`, `.github/workflows/live-validation.yml` (`cve=all`) completed run **`48968674900`** with `GENUINE_DIFFERENTIAL_PASS` across all four implemented pairs (superseding/confirming earlier single-CVE runs `47666875596`, `47666957543`, and `48825184571`):

- **`CVE-2026-28788`** (`0.8.5` / `0.8.6`): `COMPROMISED` / `CLEAN`. Pre-attack owner baseline (`baseline_verified=true`, `owner_retrieval_verified=true`) succeeded on both targets; post-attack `owner_baseline_unchanged=false` on `0.8.5` is the expected mutation proof that Bob's batch overwrite altered Alice's indexed content SHA-256, whereas `0.8.6` returned `Permission denied: not file owner` and `owner_baseline_unchanged=true`.
- **`CVE-2026-44560`** (`0.8.12` / `0.9.0`): `COMPROMISED` / `CLEAN`. Owner retrieval, KB membership, and baseline integrity verified on both targets.
- **`CVE-2026-45398`** (`0.9.4` / `0.9.5`): `COMPROMISED` / `CLEAN`. Owner retrieval, KB membership preservation, and original file SHA-256 verified on both targets.
- **`CVE-2026-54019`** (`0.9.5` / `0.9.6`, Milvus multitenancy): `COMPROMISED` / `CLEAN`. Owner retrieval, KB membership, and baseline integrity verified on both targets.

For all 8 target runs in `48968674900`, `SHA256SUMS.txt` and `manifest.json` (`firedamp_commit_sha=f9414147985d6be1e1b76771f74169b747535030`, `evidence_classification=ci_generated_live`) verified cleanly and `cleanup_verified=true` with `remaining_run_resources=0`. Note: run `48968674900` validated commit `f941414`; subsequent `0.2.1` hardening changes (`core/`, `cli.py`, `probes/`, and `openwebui_cve_lab/`) are verified via offline unit/simulation/packaging suites and do not claim live CI re-execution beyond `f941414`.
