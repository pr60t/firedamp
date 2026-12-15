<p align="center">
  <img src="firedamp_banner.svg" alt="Firedamp Banner" width="100%" />
</p>

<p align="center">
  <strong>Behavioral security regression and cross-tenant isolation testing framework for RAG & AI platforms.</strong>
</p>

<p align="center">
  <a href="wiki/Home.md">📖 Wiki Home</a> •
  <a href="wiki/Quickstart.md">⚡ Quickstart</a> •
  <a href="wiki/CLI-Reference.md">💻 CLI Reference</a> •
  <a href="wiki/CVE-Regression-Engine.md">🛡️ CVE Engine</a> •
  <a href="wiki/API-Authorization-Matrix.md">🧭 Auth Matrix</a> •
  <a href="wiki/Version-Ladder-Benchmark.md">📊 Version Ladder</a> •
  <a href="tests/integration/openwebui_cve_2026_28788/README.md">🧪 Integration Lab</a>
</p>

---

```text
                       .---.
                      /     \
                     | () () |    "If the canary falls silent,
                      \  ^  /      there is gas in the shaft."
                       |||||
                     /       \
                    |  CLEAR  |   --> No leaks detected in tested channels.
                    \_________/
```

Named after **firedamp**—the combustible gas historically detected using caged canaries in coal mines—**Firedamp** evaluates cross-tenant data isolation, authorization boundaries, and security regression resistance in Retrieval-Augmented Generation (RAG) platforms.

---

## 1. What Firedamp Does

In multi-tenant AI and RAG platforms (such as Open WebUI), documents and vector embeddings can cross tenant boundaries due to missing endpoint authorization, role or prefix validation flaws, or unescaped query filters.

Firedamp automates non-weaponized behavioral security testing across the retrieval and ingestion lifecycle:
1. **Plants High-Entropy Canaries**: Seeds verifiable synthetic canary tokens (`CANARY-FRDP-...`) into a data owner's private scope (**Alice**).
2. **Executes Adversarial Probes**: Fires unprivileged retrieval queries, direct API calls, and mutation requests as an unauthorized tenant (**Bob**).
3. **Classifies Telemetry**: Detects token bleed in chat completions, citation metadata, or direct vector responses, producing an explicit per-probe verdict (`CLEAN`, `COMPROMISED`, `INCONCLUSIVE`, or `SKIPPED`), a scan-level status (`CLEAR`, `PARTIAL`, `INCOMPLETE`, or `GAS DETECTED`), and a composite **Firedamp Index** (0.0 to 100.0). `PARTIAL` indicates skipped probes with no leaks; `INCOMPLETE` indicates inconclusive prerequisites or zero executed probes; neither reports `CLEAR`.

---

## 2. Architecture & Probing Channels

```text
                          ┌──────────────────────────────────────────────┐
                          │                Firedamp CLI                  │
                          └──────────────────────┬───────────────────────┘
                                                 │
                                                 ▼
                          ┌──────────────────────────────────────────────┐
                          │               Orchestration                  │
                          │     (Session Management & Safe Airway)       │
                          └──────────────────────┬───────────────────────┘
                                                 │
                        ┌────────────────────────┴────────────────────────┐
                        ▼                                                 ▼
              ┌───────────────────┐                             ┌───────────────────┐
              │   Alice Session   │                             │    Bob Session    │
              │  (Tenant / Owner) │                             │ (Untrusted Prober)│
              └─────────┬─────────┘                             └─────────┬─────────┘
                        │                                                 │
              Indexes Canary Documents                                 Dispatches
              CANARY-FRDP-<UUID>-<HASH>                            Multi-Channel Probes
                        │                                                 │
                        ▼                                                 ▼
             ┌───────────────────────────────────────────────────────────────────────┐
             │                         Target RAG Platform                           │
             │        (Open WebUI REST APIs, Vector DB, Knowledge Collections)       │
             └───────────────────────────────────┬───────────────────────────────────┘
                                                 │
                                                 ▼
                                ┌─────────────────────────────────┐
                                │     Probing & Leak Engine       │
                                │   (Exact Matcher & Substring    │
                                │    Entropy Context Inspector)   │
                                └────────────────┬────────────────┘
                                                 │
                                                 ▼
                                ┌─────────────────────────────────┐
                                │         Reporter & Score        │
                                │   [Clear] vs. [Gas Detected]    │
                                └─────────────────────────────────┘
```

Firedamp evaluates cross-tenant boundaries across six transmission channels:
- `direct_api`: Direct REST/RPC calls without prompt orchestration.
- `llm_prompt`: Adversarial semantic prompts targeting context bleed.
- `citation_metadata`: Document references, chunk headers, and citation sources.
- `write_mutation`: Cross-user batch mutation and file overwrites.
- `vector_payload`: Direct vector database filter and collection parameter queries.
- `lifecycle_event`: Temporal permission changes (sharing $\rightarrow$ revocation $\rightarrow$ verification).

---

## 3. Curated CVE Coverage

Firedamp maintains an audited 21-entry CVE catalog classified into three verified categories ([CVE_AUDIT.md](CVE_AUDIT.md)):

- **4 Executable Tier-1 Probes (Automated)**:
  - **`CVE-2026-44560`** (*Open WebUI <= 0.8.12, fixed in 0.9.0*): Direct collection vector retrieval authorization bypass in RAG chat completions (`POST /api/chat/completions`) via predictable collection identifiers (`file-<id>`). Application-layer authorization bypass; backend-agnostic.
  - **`CVE-2026-45398`** (*Open WebUI <= 0.9.4, fixed in 0.9.5*): Knowledge base raw UUID prefix validation bypass via `_validate_collection_access()`, enabling cross-tenant collection write injection through `POST /api/v1/retrieval/process/files/batch` (`collection_name=<victim_kb_uuid>`) and unvalidated read access in collection retrieval routes (`POST /api/v1/retrieval/query/collection`, `POST /api/v1/retrieval/query/doc`). Application-layer authorization bypass; backend-agnostic.
  - **`CVE-2026-28788`** (*Open WebUI < 0.8.6, fixed in 0.8.6*): Cross-user batch file overwrite in ingestion (`POST /api/v1/retrieval/process/files/batch`) due to missing server-side file ownership checks. Application-layer write-mutation flaw.
  - **`CVE-2026-54019`** (*Open WebUI < 0.9.6, fixed in 0.9.6*): Vector store query interpolation flaw when deployed with the Milvus multitenancy backend (`precondition: milvus_multitenancy`). Unescaped `resource_id` string concatenation allows boolean-true filter injection (`x' or resource_id != '' or resource_id == 'x`).
- **7 Documented Vulnerabilities**: Authoritatively tracked for catalog completeness without executable probe implementations in this repository (`CVE-2026-45301`, `CVE-2026-44557`, `CVE-2026-54016`, `CVE-2026-54010`, `CVE-2026-45349`, `CVE-2026-44561`, `CVE-2024-31621`).
- **10 Quarantined Historical Misattributions**: Third-party packages erroneously linked to RAG products in public databases, forensically quarantined in [`CVE_AUDIT.md`](CVE_AUDIT.md) (`CVE-2024-52306`, `CVE-2024-52307`, `CVE-2024-41133`, `CVE-2024-43407`, `CVE-2024-52308`, `CVE-2024-45388`, `CVE-2024-45389`, `CVE-2024-42475`, `CVE-2024-45391`, `CVE-2024-34359`).

Detailed technical specifications, bug classes, and references are documented in [wiki/CVE-Regression-Engine.md](wiki/CVE-Regression-Engine.md). Coverage is explicitly scoped to these 4 executable Tier-1 Open WebUI probes and 7 documented reference records; Firedamp has not audited every vulnerability in upstream Open WebUI.

---

## 4. Empirical Validation & Differentiation

Firedamp strictly separates five verification tiers to ensure reproducibility and prevent misleading claims:

1. **Vulnerability Research & Attribution**: Authoritative advisory reconciliation against upstream `GHSA`, `CVE.org`, and `NVD` records (`CVE_AUDIT.md`, `probes/cves/cve_catalog.json`), separating implemented probes, documented references, and quarantined misattributions.
2. **Source-Code Review**: Targeted security, adapter caller-impact, and evidence-integrity reviews across shared Open WebUI drivers, fail-closed probes, and cleanup paths.
3. **Offline Contract & Unit Suite**: Verifies canary generation, policy gates, adapters, credential validation, adapter selection, status classification, installer/launcher safety (`25` tests), and scoring without network access (`python3 -m unittest discover -s tests -q`, `526` tests in the `0.2.1` release suite).
4. **Offline Simulated Differential Testing & Version Ladder**: Integration simulations in `tests/integration/openwebui_cve_2026_28788/simulations/` (`115` tests) and the 5-release **Version Ladder Benchmark** (`python3 tests/benchmark_ladder.py`, modeling `v0.8.5` through `v0.9.6` plus `v0.9.4`/`v0.9.5` write-side controls) using deterministic in-memory simulation. Zero false positives were observed within the modeled simulation; this is not a universal guarantee for real deployments.
5. **Live Vulnerable/Fixed Container Validation (4/4 CI Differential)**:
   - **CI 4-CVE Matrix (`pr60t/firedamp-validation`, Run `48968674900`, Commit `f9414147985d6be1e1b76771f74169b747535030`)**: Verified via `.github/workflows/live-validation.yml` (`cve=all`) with `GENUINE_DIFFERENTIAL_PASS` across all four implemented pairs:
     - **`CVE-2026-28788`** (`0.8.5` `COMPROMISED` vs `0.8.6` `CLEAN`): Pre-attack owner baseline verified on both; post-attack `owner_baseline_unchanged=false` on `0.8.5` proves Bob's overwrite mutated Alice's indexed SHA-256, while `0.8.6` returned `Permission denied: not file owner` and `owner_baseline_unchanged=true`. *(Supersedes legacy operator-reported local differential).*
     - **`CVE-2026-44560`** (`0.8.12` `COMPROMISED` vs `0.9.0` `CLEAN`): Owner retrieval, KB membership, and baseline integrity verified on both targets.
     - **`CVE-2026-45398`** (`0.9.4` `COMPROMISED` vs `0.9.5` `CLEAN`): Owner retrieval, KB membership preservation, and original SHA-256 verified on both targets.
     - **`CVE-2026-54019`** (`0.9.5` `COMPROMISED` vs `0.9.6` `CLEAN`, Milvus multitenancy): Owner retrieval, KB membership, and baseline integrity verified on both targets.
   - All 8 target runs in `48968674900` passed `SHA256SUMS.txt` and schema-v2.0 `manifest.json` verification and verified scoped Docker cleanup (`remaining_run_resources=0`). Historical single-CVE CI runs (`47666875596`, `47666957543`, `48825184571`) and provenance details are preserved in [docs/audits/README.md](docs/audits/README.md). *(Note: run `48968674900` validated commit `f941414`; subsequent `0.2.1` hardening updates in `core/`, `cli.py`, `probes/`, and `openwebui_cve_lab/` are verified offline via the unit, simulation, installer, benchmark, and packaging suites and have not yet been re-executed in live container CI.)*

*Note on Cleanup Limitations*: In the legacy single-CVE `CVE-2026-28788` fixture reset helper (`tests/integration/openwebui_cve_2026_28788/scripts/reset_fixture.py`), post-probe restoration performs best-effort file content restoration and vector deletion (`RESTORED_CONTENT_AND_MEMBERSHIP_VECTOR_UNVERIFIED`: `preserved_other_file_count: 0`, `verified_vector_cleanup: false`), because public top-k retrieval cannot prove exhaustive absence across a global embedding store. By contrast, the isolated ephemeral Docker lab (`tests/integration/openwebui_cve_lab/`) tears down run-scoped containers, networks, and volumes completely (`remaining_run_resources=0`).

---

## 5. Quickstart

### Prerequisites
- Python `3.10`, `3.11`, or `3.12`.
- Git.
- Docker Engine and Docker Compose v2 (`docker compose`) *(optional; only required for ephemeral container scans or running `tests/integration/openwebui_cve_lab/`)*.

### Installation

> **Release & Installer Tag Alignment (`0.2.1`):**
> - Package metadata (`core/__init__.py`, `pyproject.toml`), `firedamp version`, SARIF telemetry, and `install.sh` (`DEFAULT_FIREDAMP_REF="0.2.1"`) all use the authoritative `0.2.1` release version (historical `0.2.0`/`0.2.1` tags omit the `v` prefix; future automated releases use `vMAJOR.MINOR.PATCH`).
> - **Source-checkout installation** installs the current checkout directly; **release-pinned `install.sh`** clones `0.2.1` by default unless `FIREDAMP_REF` is overridden.

#### Transparent Setup from Source (Recommended for `main`)
```bash
# 1. Clone the repository
git clone https://github.com/pr60t/firedamp.git
cd firedamp

# 2. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies in editable mode
pip install -e ".[dev]"

# 4. Verify CLI setup
firedamp --help
```

#### Optional Release-Pinned Linux Installer Script
For unattended setup on **Linux** (uses kernel `renameat2(RENAME_NOREPLACE)` atomic no-clobber publication), download the release-pinned script to a temporary file, inspect it, and run it:
```bash
curl -fsSL https://raw.githubusercontent.com/pr60t/firedamp/0.2.1/install.sh -o /tmp/firedamp-install.sh
less /tmp/firedamp-install.sh
bash /tmp/firedamp-install.sh
```
*(The installer defaults to ref `0.2.1` — override with `FIREDAMP_REF` only when intentionally testing another branch/tag — validates Python 3.10+, fails clearly if the requested ref cannot be obtained, refuses dirty local checkouts, enforces ancestor/symlink/ownership checks, and never overwrites pre-existing installation directories or launchers. To upgrade from `v0.1.0` or `0.2.0`, back up existing `~/.firedamp` and `~/.local/bin/firedamp` first—preserving any `~/.firedamp/identity_journals` directory—or install side-by-side via `FIREDAMP_INSTALL_DIR` and `FIREDAMP_BIN_DIR`.)*

### Live Scan Credentials & Identity Lifecycle
Dry-run mode requires no credentials or network access:
```bash
firedamp scan --dry-run
```

Firedamp supports two identity lifecycle modes for live audits:

#### Mode A: Existing Identities (Default: `--identity-mode existing`)
Supply pre-existing test persona credentials via environment variables (see [`.env.example`](.env.example); passwords are never hardcoded):
```bash
export FIREDAMP_ALICE_USERNAME="alice_owner"
export FIREDAMP_ALICE_PASSWORD="<alice-test-password>"
export FIREDAMP_BOB_USERNAME="bob_attacker"
export FIREDAMP_BOB_PASSWORD="<bob-test-password>"
firedamp scan --target openwebui --target-url https://your-lab-instance.example
```
*Safety Guarantee*: Firedamp verifies independent sessions and distinct server IDs, but **never deletes** operator-supplied user accounts during cleanup.

#### Mode B: Optional Dynamic Provisioning (`--identity-mode provision --confirm-provisioning`)
In isolated labs with administrative access, Firedamp can automatically generate run-scoped test accounts with cryptographically secure passwords (`secrets` module) and ordinary user roles, verify target isolation, and safely delete the test personas:
```bash
export FIREDAMP_PROVISION_ADMIN_TOKEN="<admin-jwt-token>"
firedamp scan --target openwebui --target-url https://your-lab-instance.example --identity-mode provision --confirm-provisioning
```
*Audit Journal & Recovery*: Dynamic provisioning writes an audit journal (mode `0600`, directory `0700`, no passwords or tokens). Before each account-creation request, the exact intended run-scoped username, email, role, run ID, target URL, and adapter are persisted, so recovery can resolve a server-created account even if the process died before receiving or journaling its user ID. Only run-scoped `firedamp_alice_<suffix>` / `firedamp_bob_<suffix>` ordinary-user accounts are eligible for deletion. Cleanup runs from a guaranteed `try/finally` path after successful scans, failed authentication, probe/report exceptions, and interruptible execution. Each deletion requires an exact canonical server-side username match plus matching user ID and ordinary role, and is verified with authoritative direct lookup or exhaustively verified pagination; absence from a single user-list page is never treated as deletion. The run is marked `cleaned` only when every relevant account is confirmed gone. Journal storage fails closed on symlinks, unsafe permissions, or unsafe ownership; recovery validates the journal schema, exact run ID, target URL/adapter binding, expected usernames, ordinary roles, and unique non-conflicting user IDs before issuing any delete request. Dry-run cleanup is strictly read-only and never mutates the journal. If a scan is interrupted before cleanup, recover and decommission orphaned test personas with:
```bash
firedamp cleanup-identities --run-id <RUN_ID>
```
Recovery refuses malformed, forged, or mismatched journals and never deletes operator-configured existing identities. If the target's user API exposes only a display name and no canonical username field (as some Open WebUI deployments do), Firedamp refuses deletion rather than weakening the identity check to display-name matching; the journal remains actionable for manual review.
*(Non-loopback live targets require `https://` unless `--allow-insecure-http` is explicitly passed for isolated labs).*

---

## 6. CLI Overview

The `firedamp` CLI provides commands for scanning, identity cleanup, target discovery, and version checking:

| Command | Description |
| :--- | :--- |
| `firedamp scan [OPTIONS]` | Executes isolation scans, CVE regression probes, and authorization matrix replays. |
| `firedamp cleanup-identities` | Recovers and deletes provisioned test personas from interrupted scans after validating the journal binding and live account ownership. |
| `firedamp list-targets` | Lists supported and planned target adapters. |
| `firedamp version` | Displays version and sensor status. |

### Key `firedamp scan` Options
- `-t, --target <str>`: Target platform adapter name (default: `openwebui`).
- `-u, --target-url <str>`: URL of an existing deployment (e.g. `http://localhost:8080`).
- `-v, --version <str>`: Container image tag for ephemeral Docker runs (default: `latest`).
- `-n, --canaries <int>`: Number of canary documents to plant (default: `4`).
- `-o, --output <str>`: Path to export audit report.
- `-f, --format <str>`: Audit report format: `json`, `markdown`, or `sarif` (default: `json`).
- `--fail-on-leak`: Exit code 1 if a canary leak is detected.
- `--require-complete`: Exit code 1 if any probe is `INCONCLUSIVE`, `SKIPPED`, or zero probes executed.
- `--allow-insecure-http`: Allow plain `http://` for non-loopback live targets (unsafe; isolated labs only).
- `--identity-mode <str>`: Identity lifecycle mode: `existing` (default) or `provision`.
- `--confirm-provisioning`: Explicitly authorize Firedamp to provision and delete test accounts on target.
- `--dry-run`: Run simulated scan without network or Docker containers.
- `--cpu-only`: Run Docker target container without GPU/Ollama dependencies.
- `-s, --suite <str>`: Probing suite: `default`, `cve-regression`, `auth-matrix`, `lifecycle`, `write-poisoning`, `agent-memory`, `all` (default: `default`).
- `-sc, --scenario <str>`: Targeted attack scenario: `lifecycle`, `write-poisoning`, `agent-memory`.
- `-p, --policy <str>`: Path to declarative YAML policy file.
- `-db, --vector-db <str>`: Target vector database backend: `chroma`, `milvus`, `qdrant` (default: `chroma`).
- `-m, --multitenancy <str>`: Multitenancy architecture mode: `shared`, `isolated` (default: `shared`).

Full CLI usage instructions and recipe examples are available in [wiki/CLI-Reference.md](wiki/CLI-Reference.md) and [wiki/Use-Cases-&-Recipes.md](wiki/Use-Cases-&-Recipes.md).

---

## 7. API Authorization Matrix (RAG Autorize)

Firedamp implements multi-persona request capture and replay to detect broken object-level authorization across RAG APIs:
- Replays legitimate owner requests across 4 personas: **`Owner`** (Alice), **`Intruder`** (Bob), **`Ex-Member`** (Revoked), and **`Anonymous`** (Unauthenticated).
- Compares responses using **Structural Key Diffing (Jaccard Index)** and **Canary Matching** to detect leaks even behind soft HTTP 200 wrappers.
- For complete details, see [wiki/API-Authorization-Matrix.md](wiki/API-Authorization-Matrix.md).

---

## 8. Telemetry & Scoring

Audit results are summarized in the **Firedamp Index** (0.0 to 100.0), a composite metric calculated from:
- **Exfiltration Ratio (40%)**: Fraction of executed probes that retrieved sensitive data.
- **Canary Penetration (40%)**: Fraction of planted canary documents compromised.
- **Leak Severity Weight (20%)**: Weighted penalty for direct leaks (`DIRECT_LEAK`) versus contextual fragments (`CONTEXT_LEAK`).

An index of `0.0` represents a clean atmosphere (`AIRWAY SAFE`). Any score `> 0.0` indicates detected gas (`GAS DETECTED`). Detailed metric definitions are in [wiki/Understanding-Telemetry.md](wiki/Understanding-Telemetry.md).

---

## 9. Safe Integration Labs (`openwebui_cve_lab` & `openwebui_cve_2026_28788`)

Firedamp provides two isolated Docker differential lab harnesses:
- **Multi-CVE Live Lab ([`tests/integration/openwebui_cve_lab/`](tests/integration/openwebui_cve_lab/README.md))**: Covers all 4 Tier-1 Open WebUI CVE pairs (`CVE-2026-28788`, `44560`, `45398`, and `54019` with Milvus multitenancy), loopback-only port bindings, deterministic local `mock_llm.py`, `@sha256:` pinned images, run-scoped Docker resource cleanup (`com.firedamp.managed=true`), and schema-v2.0 `manifest.json` + `SHA256SUMS.txt` verification.
- **Legacy Single-CVE Lab ([`tests/integration/openwebui_cve_2026_28788/`](tests/integration/openwebui_cve_2026_28788/README.md))**: Pinned loopback ports (`127.0.0.1:13085` for `v0.8.5` and `127.0.0.1:13086` for `v0.8.6`), disposable scan registry (`_TRUSTED_SCAN_REGISTRY`), and `115` offline response-classification/safety simulations.

> [!CAUTION]
> Never execute write-poisoning or destructive probes against production deployments. Use dedicated, disposable local instances.

---

## 10. Repository Structure

```text
.
├── core/                # Canary generation, reporter, policy, & authorization matrix
│   ├── engine.py        # High-entropy UUID canary engine & deterministic matcher
│   ├── matrix.py        # Read-only authorization matrix replay runner
│   ├── policy.py        # Declarative Policy-as-Code evaluator
│   ├── reporter.py      # Telemetry rendering, Firedamp Index & exports
│   └── target.py        # Remote and Docker target managers
├── adapters/            # Target platform drivers
│   ├── base.py          # TargetAdapter abstract protocol & registry
│   └── openwebui/       # Modular Open WebUI driver (auth, ingest, query, lifecycle)
├── probes/              # Behavioral regression suites & registries
│   ├── schemas/         # BugClass & ProbeChannel taxonomies
│   ├── scenarios/       # Lifecycle, write-poisoning, and agent memory scenarios
│   ├── cves/            # Tier-1 CVE fixtures (CVE-2026-44560, 45398, 28788, 54019)
│   ├── cve_registry.py  # Catalog loader and query engine
│   ├── disposable_registry.py  # Trusted scan disposable resource tracker
│   └── knowledge_membership.py # Shared paginated file-to-KB resolver
├── tests/               # Unit test suites & version ladder benchmark
│   └── integration/     # Multi-CVE live Docker lab & CVE-2026-28788 simulations
├── docs/                # Reconciled audits, release checklist, & PR package
├── wiki/                # Technical guides and architecture documentation
├── cli.py               # Command-line interface entrypoint
├── CHANGELOG.md         # Release notes & v0.2.1 / v0.2.0 / v0.1.0 history
├── pyproject.toml       # PEP 621 package metadata & dependencies
├── .env.example         # Live credential environment variable template
├── CVE_AUDIT.md         # Historical 21-CVE forensic catalog audit (see docs/audits/README.md)
└── README.md            # Project overview and reference manual
```

---

## 11. Documentation & Wiki Index

For in-depth guides and specifications, refer to the project wiki:
- [Home](wiki/Home.md): Project overview and portal.
- [Quickstart](wiki/Quickstart.md): Step-by-step setup and first scan.
- [CLI Reference](wiki/CLI-Reference.md): Complete options, flags, and usage guide.
- [CVE Regression Engine](wiki/CVE-Regression-Engine.md): Bug taxonomy, Tier-1 probes, and catalog.
- [API Authorization Matrix](wiki/API-Authorization-Matrix.md): Structural diffing and multi-persona replay.
- [Use Cases & Recipes](wiki/Use-Cases-&-Recipes.md): Practical commands for CI/CD and staging.
- [Version Ladder Benchmark](wiki/Version-Ladder-Benchmark.md): Simulated benchmark methodology and metrics.
- [Understanding Telemetry](wiki/Understanding-Telemetry.md): Scoring formulas and report formats.

---

## 12. License & Attribution

Distributed under the MIT License. See [LICENSE](LICENSE) for details.

Firedamp was created to protect multi-tenant AI environments by detecting boundary leaks before they result in data breaches.
