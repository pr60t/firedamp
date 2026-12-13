# Firedamp v0.2.0 Release Announcement (Draft)

Firedamp `v0.2.0` hardens multi-tenant RAG isolation testing across Open WebUI and expands empirical verification from offline simulations to a full 4-CVE isolated Docker differential suite.

### Highlights

- **4-CVE Live Differential Validation**: Verified vulnerable-versus-patched behavior across four Open WebUI CVEs (`CVE-2026-28788` `0.8.5`/`0.8.6`, `CVE-2026-44560` `0.8.12`/`0.9.0`, `CVE-2026-45398` `0.9.4`/`0.9.5`, and `CVE-2026-54019` `0.9.5`/`0.9.6` under live Milvus multitenancy) with verified owner baselines, SHA-256 manifests, and run-scoped Docker cleanup.
- **Fail-Closed Probe & Policy Engine**: Unexpected HTTP 4xx/5xx responses, transport errors, and incomplete baseline checks now report `INCONCLUSIVE` rather than `CLEAN`, backed by `--require-complete` CI gating.
- **Hardened Open WebUI Adapter & Identity Lifecycle**: Added no-redirect uploads, private knowledge-base `access_grants: []` ACLs, null-safe response parsing, `--identity-mode existing|provision`, `0600` locked recovery journals (`firedamp cleanup-identities`), and strict credential/token scrubbing.
- **Safer Atomic Linux Installer**: `install.sh` now publishes launchers atomically via kernel `renameat2(RENAME_NOREPLACE)` with ancestor symlink, ownership, and dirty-checkout guards.
- **Offline Regression & Packaging Verification**: Verified with `495` unit tests, `115` integration simulation tests, `23` installer safety tests, a 5-release simulated version ladder benchmark, and isolated wheel CLI smoke checks.

*(Scope note: Executable CVE coverage focuses on these four specific Open WebUI vulnerabilities and does not constitute an audit of all upstream Open WebUI features or other RAG platforms.)*
