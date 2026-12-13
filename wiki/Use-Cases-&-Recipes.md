# 🛠️ Real-World Use Cases & Recipes

Here are the most common ways to deploy and use Firedamp in practice.

---

### Recipe 1: Pre-Release Version Testing (Ephemeral Docker)
**Scenario:** You want to test whether a new version of Open WebUI (e.g. `main` or `v0.5.0`) has cross-tenant isolation vulnerabilities before deploying it to your team.

```bash
firedamp scan \
  --target openwebui \
  --version main \
  --cpu-only \
  --canaries 6
```

- **How it works:** Firedamp automatically pulls the image, starts an isolated test container on an ephemeral port, seeds Alice's private documents, tests Bob's access, reports the score, and tears down the container and its volumes cleanly.

---

### Recipe 2: Auditing an Existing Staging/Local Server
**Scenario:** You have an active Open WebUI instance already running at `http://localhost:8080` (or `https://rag-staging.internal:8443`; non-loopback `http://` requires `--allow-insecure-http`) and want to check if existing tenant permissions work as expected.

```bash
export FIREDAMP_ALICE_USERNAME="alice_owner"
export FIREDAMP_ALICE_PASSWORD="<alice-password>"
export FIREDAMP_BOB_USERNAME="bob_attacker"
export FIREDAMP_BOB_PASSWORD="<bob-password>"

firedamp scan \
  --target-url http://localhost:8080 \
  --canaries 4 \
  --output security-audit.md \
  --format markdown
```

> ⚠️ **Permission & Data Notice:** Only test systems you own or have explicit written authorization to audit (disposable local/dev instances are strongly recommended). Cleanup removes the files, collections, and chats created during the audit; in default `--identity-mode existing`, operator-supplied test user accounts remain untouched in the target database (use `--identity-mode provision --confirm-provisioning` in isolated labs for run-scoped account creation and teardown).

---

### Recipe 3: Historical CVE Regression Probing
**Scenario:** Verify that known authorization and boundary CVEs (such as predictable collection IDs, raw UUID bypasses, or cross-user write overwriting) are effectively patched on your target instance.

```bash
# Export test persona credentials first (Mode A)
export FIREDAMP_ALICE_USERNAME="alice_owner"
export FIREDAMP_ALICE_PASSWORD="<alice-password>"
export FIREDAMP_BOB_USERNAME="bob_attacker"
export FIREDAMP_BOB_PASSWORD="<bob-password>"

# Run only the Tier-1 CVE behavioral probes (pass --vector-db milvus --multitenancy shared
# when targeting a Milvus multitenancy deployment so CVE-2026-54019 is not SKIPPED under --require-complete)
firedamp scan \
  --target-url http://localhost:8080 \
  --suite cve-regression \
  --output cve-report.json

# Or run the full combined suite (prompts + CVE probes)
firedamp scan \
  --target-url http://localhost:8080 \
  --suite all \
  --fail-on-leak
```

---

### Recipe 4: API Authorization Matrix (RAG Autorize)
**Scenario:** Replay recorded Owner operations (document ingestion, queries, metadata mutations) against unprivileged Intruder, Ex-Member, and Anonymous roles to uncover IDOR/BOLA or broken object-level authorization via Jaccard key diffs.

```bash
firedamp scan \
  --target-url http://localhost:8080 \
  --suite auth-matrix \
  --output auth-matrix-report.json
```

---

### Recipe 5: Testing Non-Default Vector Database Architectures
**Scenario:** Audit enterprise deployments utilizing partitioned Milvus or Qdrant vector databases in shared metadata multitenancy mode.

```bash
firedamp scan \
  --target-url http://localhost:8080 \
  --vector-db milvus \
  --multitenancy shared \
  --suite all \
  --fail-on-leak
```

---

### Recipe 6: Probing Time & Sequence Attacks (Revocation Races & Cache Staleness)
**Scenario:** Audit temporal isolation boundaries to ensure concurrent queries during ACL revocation cannot slip through, post-revocation cache TTLs do not leak stale data, and collections deleted while embedding do not orphan chunks in shared stores.

```bash
firedamp scan \
  --target-url http://localhost:8080 \
  --scenario lifecycle \
  --output lifecycle-audit.json
```

---

### Recipe 7: Write-Side Poisoning & Cross-Tenant Document Injection
**Scenario:** Verify cross-tenant write isolation by attempting to inject documents into another user's collection or overwrite another user's files with unprivileged credentials, validating whether subsequent benign queries return adversarial tracers.

```bash
firedamp scan \
  --target-url http://localhost:8080 \
  --scenario write-poisoning \
  --fail-on-leak
```

---

### Recipe 8: Auditing Agent Memory Scratchpads & MCP Tool Caches
**Scenario:** Probe long-term agent memory routes (`user-memory-*`, `/api/v1/memories/`) to verify users cannot dump another tenant's scratchpad, and execute identical tool actions across sessions to detect cross-tenant prompt cache bleed.

```bash
firedamp scan \
  --target-url http://localhost:8080 \
  --scenario agent-memory \
  --output memory-audit.json
```

---

### Recipe 9: Policy-as-Code Enforcement
**Scenario:** Enforce customized organizational risk tolerance (e.g. failing on direct leaks, allowing bounded index thresholds on staging, or whitelisting specific test channels) via declarative YAML.

```bash
firedamp scan \
  --target-url http://localhost:8080 \
  --policy ./policies/enterprise.yaml \
  --suite all \
  --fail-on-leak
```

---

### Recipe 10: Continuous Integration in GitHub Actions (DevSecOps)
**Scenario:** You want every Pull Request or nightly build to verify that RAG permissions and vector database namespaces haven't broken.

Create `.github/workflows/audit.yml` in your repo (this repository's `.github/workflows/audit.yml` runs a non-SARIF dry-run simulation smoke check by default; customize with live lab/target credentials if auditing a live instance):

```yaml
name: RAG Cross-Tenant Isolation Audit

on: [push, pull_request]

jobs:
  isolation-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -e .

      # Generate Markdown PR summary
      - name: Run Firedamp Audit
        run: |
          firedamp scan --target openwebui --cpu-only --output report.md --format markdown --dry-run
          cat report.md >> "$GITHUB_STEP_SUMMARY"

      # Break build on simulated leak or incomplete coverage
      - name: Enforce Zero-Leak Policy
        if: always()
        run: |
          firedamp scan --target openwebui --cpu-only --output results.sarif --format sarif --fail-on-leak --require-complete --dry-run
```

