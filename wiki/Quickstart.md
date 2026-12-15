# 🚀 Quickstart Guide

Get Firedamp installed, run an offline simulation, and audit a multi-tenant RAG target.

---

### Prerequisites

- **Python**: `3.10`, `3.11`, or `3.12`.
- **Git**: Required for source checkouts and the release-pinned Linux installer.
- **Docker Engine + Docker Compose v2 (`docker compose`)** *(optional)*: Only required when running ephemeral target containers (`firedamp scan --target openwebui --version ...`) or the multi-CVE differential Docker lab (`tests/integration/openwebui_cve_lab/`). Offline `--dry-run` scans, unit tests, and `--target-url` scans against an already-running server do not require a local Docker daemon.

---

### Step 1: Install Firedamp

> **Version & Tag Note:** Package metadata (`core/__init__.py`, `pyproject.toml`), `firedamp version`, and `install.sh` (`DEFAULT_FIREDAMP_REF="0.2.1"`) are aligned on `0.2.1` (historical `0.2.0`/`0.2.1` tags omit the `v` prefix; future automated releases use `vMAJOR.MINOR.PATCH`).

#### Option A: Setup from Source (Recommended Cross-Platform)
```bash
# 1. Clone the repository
git clone https://github.com/pr60t/firedamp.git
cd firedamp

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install runtime package (or editable with dev tools for running test/build suites)
pip install -e .
# Optional dev dependencies (pytest, ruff, mypy):
# pip install -e ".[dev]"
```

Verify your installation:
```bash
firedamp --help
firedamp version
firedamp list-targets
```

#### Option B: Release-Pinned Linux Installer Script (`0.2.1`)
Download the `0.2.1` installer to a temporary file, inspect it, and run it (uses kernel `renameat2(RENAME_NOREPLACE)` atomic no-clobber publication):
```bash
curl -fsSL https://raw.githubusercontent.com/pr60t/firedamp/0.2.1/install.sh -o /tmp/firedamp-install.sh
less /tmp/firedamp-install.sh
bash /tmp/firedamp-install.sh
```
*(Override `FIREDAMP_REF` only when intentionally installing a different ref. The installer fails clearly if the requested ref cannot be obtained and refuses dirty local Git checkouts, symlinks on install/launcher paths, and existing install/launcher targets. To upgrade from `v0.1.0` or `0.2.0`, move `~/.firedamp` and `~/.local/bin/firedamp` to `.bak`—preserving any `~/.firedamp/identity_journals`—or set `FIREDAMP_INSTALL_DIR` and `FIREDAMP_BIN_DIR` for a side-by-side install.)*

---

### Step 2: Run Offline Simulation & Verification (No Docker Needed)

Run a dry-run atmospheric scan without network or Docker access:
```bash
firedamp scan --dry-run
firedamp scan --dry-run --suite cve-regression
```

From a source checkout, you can also run the offline verification suites:
```bash
python3 -m unittest discover -s tests -q
python3 -m unittest discover -s tests/integration/openwebui_cve_2026_28788/simulations -q
python3 tests/benchmark_ladder.py
```

---

### Step 3: Run an Audit Against a Target Instance

> ⚠️ **Permission Notice:** Only run Firedamp against systems you own or have explicit written authorization to test. Never run write-mutation or dynamic-provisioning probes against production instances.

#### Mode A: Existing Identities (Default: `--identity-mode existing`)
Configure pre-existing test persona credentials via environment variables (see [`.env.example`](https://github.com/pr60t/firedamp/blob/main/.env.example)):
```bash
export FIREDAMP_ALICE_USERNAME="alice_owner"
export FIREDAMP_ALICE_PASSWORD="<alice-password>"
export FIREDAMP_BOB_USERNAME="bob_attacker"
export FIREDAMP_BOB_PASSWORD="<bob-password>"

firedamp scan --target openwebui --target-url http://localhost:8080 --suite all --require-complete
```
*Non-loopback live targets require `https://` unless `--allow-insecure-http` is explicitly passed for isolated labs.* Operator-supplied accounts are **never deleted** during cleanup.

#### Mode B: Optional Dynamic Provisioning (`--identity-mode provision --confirm-provisioning`)
In an isolated lab with administrative access:
```bash
export FIREDAMP_PROVISION_ADMIN_TOKEN="<admin-jwt-token>"

firedamp scan --target openwebui --target-url http://localhost:8080 \
  --identity-mode provision --confirm-provisioning
```
If a provisioning run is interrupted before teardown, recover and delete run-scoped test accounts via:
```bash
firedamp cleanup-identities --run-id <RUN_ID>
```
*(Provisioning mode persists pre-creation intents and an audit journal with `0600` permissions, verifies canonical server-side usernames and ordinary roles before deletion, and refuses deletion rather than falling back to display-name-only matching.)*

---

### Step 4: Interpret Probe Outcomes

Every executed probe is classified into one of four explicit states (`--require-complete` exits non-zero on any `INCONCLUSIVE` or `SKIPPED` probe, or if zero probes execute):

| Status | Meaning |
| :--- | :--- |
| **`CLEAN`** | Attacker was blocked (or mutation/injection did not occur), attacker authentication was positively verified, and owner baseline integrity remained intact. |
| **`COMPROMISED`** | A synthetic canary (`CANARY-FRDP-...`) planted in Alice's private scope leaked to Bob or mutated Alice's indexed resource. |
| **`INCONCLUSIVE`** | Setup, owner baseline, transport, authentication, or readback failed (e.g., HTTP 5xx, unexpected 4xx, unreachable endpoint); never downgraded to `CLEAN`. |
| **`SKIPPED`** | Required architectural precondition (such as `milvus_multitenancy` for `CVE-2026-54019`) was not active on the target profile. |

---

### Step 5: Run Multi-CVE Live Docker Validation & Verify Evidence

To reproduce all four Tier-1 Open WebUI vulnerable/fixed container differentials locally (requires Docker Engine, Docker Compose v2, and GHCR pull access):
```bash
python3 tests/integration/openwebui_cve_lab/runner.py --cve all
```
Artifacts are written by default under `tests/integration/openwebui_cve_lab/evidence/latest/<cve>/<role>/` (or `--output-dir <dir>`), containing `manifest.json`, `<cve>-<role>.json`, `cleanup-<role>.json`, and `SHA256SUMS.txt`. Verify checksums from a target directory with:
```bash
(cd tests/integration/openwebui_cve_lab/evidence/latest/cve-2026-28788/vulnerable && sha256sum -c SHA256SUMS.txt)
```
Firedamp labels all lab containers, networks, and volumes with `com.firedamp.managed=true` and `com.firedamp.run_id=<run_id>`, and removes only verified run-scoped resources (never `docker system prune`).

---

### Troubleshooting

- **Missing credentials (`FIREDAMP_ALICE_PASSWORD` / `FIREDAMP_BOB_PASSWORD`)**: Copy `.env.example` or export the environment variables before running non-`--dry-run` scans.
- **Plain `http://` error on non-loopback URL**: Use `https://` or explicitly pass `--allow-insecure-http` in an isolated lab.
- **Permission denied on `/var/run/docker.sock`**: Add your user to the `docker` group or run offline simulations (`--dry-run`, `tests/integration/openwebui_cve_2026_28788/simulations/`, `tests/benchmark_ladder.py`) without Docker.
- **`CVE-2026-54019` marked `SKIPPED`**: Pass `--vector-db milvus --multitenancy shared` when auditing a Milvus multitenancy deployment.
