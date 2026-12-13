# Multi-CVE Isolated Live Validation Lab

Extends the `tests/integration/openwebui_cve_2026_28788/` architecture to support isolated vulnerable-versus-fixed Docker differential validation across all four executable Tier-1 Open WebUI probes:

| CVE ID | Advisory | Vulnerable | Fixed | Backend & Preconditions | Expected Differential |
|---|---|---|---|---|---|
| `CVE-2026-28788` | `GHSA-jjp7-g2jw-wh3j` | `0.8.5` | `0.8.6` | Chroma (`shared`), `authenticated_user`, `knowledge_of_victim_file_id` | `COMPROMISED` vs `CLEAN` |
| `CVE-2026-44560` | `GHSA-h36f-rqpx-j5wx` | `0.8.12` | `0.9.0` | Chroma (`shared`) + deterministic local OpenAI-compatible LLM/embeddings (`mock_llm.py`) | `COMPROMISED` vs `CLEAN` |
| `CVE-2026-45398` | `GHSA-4g37-7p2c-38r9` | `0.9.4` | `0.9.5` | Chroma (`shared`), `authenticated_user`, `knowledge_of_victim_kb_uuid` (`process/files/batch` write + read controls) + deterministic local embeddings (`mock_llm.py`) | `COMPROMISED` vs `CLEAN` |
| `CVE-2026-54019` | `GHSA-p5cp-r7rg-qpxc` | `0.9.5` | `0.9.6` | Milvus standalone (`etcd` + `minio` + `milvus`, `ENABLE_MILVUS_MULTITENANCY_MODE=true`) + deterministic local embeddings | `COMPROMISED` vs `CLEAN` |

## Prerequisites

- **Python**: `3.10`, `3.11`, or `3.12` with `requirements.txt` installed (`pip install -r requirements.txt` or `pip install -e .`).
- **Docker Engine + Docker Compose v2 (`docker compose`)** with access to `/var/run/docker.sock` and GHCR / Docker Hub pull access for pinned Open WebUI, `python:3.12-slim`, and (for `CVE-2026-54019`) `etcd`/`minio`/`milvus` images.

## Safety & Provenance Guarantees

1. **Loopback-Only Exposure:** Open WebUI binds strictly to `127.0.0.1:<ephemeral_port>:8080`. Helper services (`mock-llm`, `etcd`, `minio`, `milvus-standalone`) run internal-only on the per-run Compose bridge network with zero host ports published.
2. **Immutable Image Digests:** Every container image is resolved and pinned to `@sha256:<digest>` before `docker compose up`.
3. **Run-Scoped Ownership & Safe Cleanup:** Every container, network, and volume carries `com.firedamp.managed=true` and `com.firedamp.run_id=<run_id>`. Before deletion, `docker_manager.verify_and_cleanup_project()` verifies ownership labels and preserves any unverified resource rather than running `docker system prune` or unscoped deletes.
4. **Evidence Provenance (`provenance.py`, schema v2.0):** Records run metadata, image digests, `config_hash`, backend/preconditions, Python/Docker versions, timestamps, expected/observed outcomes, canary/baseline/cleanup verifications, and SHA-256 checksums (`SHA256SUMS.txt` + `manifest.json`), explicitly distinguishing `simulation`, `locally_reproduced_live`, `ci_generated_live`, `operator_reported`, and `independently_authenticated` without claiming external origin authentication from SHA-256 checksums alone.

## Usage

```bash
# Validate a single CVE pair locally (requires accessible Docker daemon + GHCR pull access)
python3 tests/integration/openwebui_cve_lab/runner.py --cve CVE-2026-54019

# Validate all four CVE pairs locally into a custom evidence directory
python3 tests/integration/openwebui_cve_lab/runner.py --cve all --output-dir /tmp/firedamp-live-evidence
```

### Inspecting and Verifying Evidence

Each target directory (`<output_dir>/<cve_lower>/<vulnerable|fixed>/`) contains:
- `<cve_lower>-<role>.json`: Probe outcome (`observed_result`, `passed`, `canary_verification`, `baseline_verification`). Note that for write-overwrite `CVE-2026-28788`, `owner_baseline_unchanged=false` on vulnerable `0.8.5` is the expected post-attack proof that Bob's overwrite mutated Alice's pre-attack baseline, whereas `owner_baseline_unchanged=true` on fixed `0.8.6` proves integrity remained intact.
- `manifest.json`: Schema v2.0 provenance manifest recording commit SHA, immutable image digest, config hash, and artifact checksums.
- `cleanup-<role>.json`: Scoped Docker cleanup verification (`cleanup_verified=true`, `remaining_run_resources=0`).
- `SHA256SUMS.txt`: Checksums for `manifest.json` and target JSON/diagnostic artifacts.

Verify checksums locally:
```bash
(cd /tmp/firedamp-live-evidence/cve-2026-28788/vulnerable && sha256sum -c SHA256SUMS.txt)
```

In GitHub Actions, `.github/workflows/live-validation.yml` runs the isolated matrix via `workflow_dispatch` (`cve=all` or an individual CVE) and executes `verify_ci_evidence_tree()` on the generated tree before scoped Docker cleanup verification and artifact upload.
