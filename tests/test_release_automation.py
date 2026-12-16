"""Regression tests for automated release management, versioning policy, and publication gates."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any

import yaml

from scripts.release_manager import (
    REQUIRED_CI_CHECKS,
    REQUIRED_LIVE_CVES,
    _extract_changelog_section,
    _fetch_ci_checks_from_github,
    _git_diff_against,
    _merge_ci_check_overrides,
    _run_gh_json,
    _verify_live_validation_via_github,
    build_artifacts,
    calculate_next_version,
    check_release_sync,
    commit_modifies_release_version,
    compute_security_digest,
    compute_sha256_file,
    evaluate_publication_gates,
    execute_release_publish,
    is_reuse_eligible_diff,
    main as release_manager_main,
    normalize_tag_to_version,
    parse_semver,
    plan_asset_uploads,
    read_canonical_version,
    render_release_notes,
    resolve_expected_tag,
    sync_release_references,
    verify_artifact_bundle,
    verify_checksums_file,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _passing_ci_checks() -> dict[str, dict[str, str]]:
    return {
        name: {"status": "completed", "conclusion": "success"}
        for name in REQUIRED_CI_CHECKS
    }


def _passing_live_validation(
    *,
    source_commit_sha: str,
    source_tree_sha: str,
    security_digest: str,
    run_id: str = "49283584941",
    overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "status": "completed",
        "conclusion": "success",
        "source_commit_sha": source_commit_sha,
        "source_tree_sha": source_tree_sha,
        "security_digest": security_digest,
        "cves": {
            cve: {
                "status": "GENUINE_DIFFERENTIAL_PASS",
                "baseline_verified": True,
                "cleanup_verified": True,
                "checksums_verified": True,
            }
            for cve in REQUIRED_LIVE_CVES
        },
    }
    if overrides:
        payload.update(overrides)
    return payload


def _create_synthetic_repo(root: Path, version: str = "0.2.1") -> None:
    (root / "core").mkdir(parents=True, exist_ok=True)
    (root / "adapters").mkdir(parents=True, exist_ok=True)
    (root / "probes" / "cves").mkdir(parents=True, exist_ok=True)
    (root / "policies").mkdir(parents=True, exist_ok=True)
    (root / "wiki").mkdir(parents=True, exist_ok=True)

    for src in (
        "pyproject.toml",
        "install.sh",
        "README.md",
        "CHANGELOG.md",
        "wiki/Home.md",
        "wiki/Quickstart.md",
        "wiki/_Sidebar.md",
        "probes/cves/CVE_CATALOG.md",
        "probes/cves/cve_catalog.json",
        "cli.py",
        "requirements.txt",
        "LICENSE",
    ):
        src_path = REPO_ROOT / src
        if src_path.exists():
            dst_path = root / src
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_path, dst_path)

    for folder in ("core", "adapters", "probes", "policies"):
        for item in (REPO_ROOT / folder).rglob("*"):
            if item.is_file() and "__pycache__" not in item.parts:
                rel = item.relative_to(REPO_ROOT)
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dst)

    (root / "core" / "__init__.py").write_text(
        f'"""Synthetic repo."""\n__version__ = "{version}"  # x-release-please-version\n',
        encoding="utf-8",
    )
    (root / ".release-please-manifest.json").write_text(
        json.dumps({".": version}, indent=2) + "\n", encoding="utf-8"
    )
    (root / "MANIFEST.in").write_text(
        "include LICENSE README.md CHANGELOG.md pyproject.toml requirements.txt install.sh probes/cves/cve_catalog.json\n"
        "recursive-include core *.py\nrecursive-include adapters *.py\nrecursive-include probes *.py\n",
        encoding="utf-8",
    )


class TestVersioningPolicyAndBootstrap(unittest.TestCase):
    """Verify SemVer calculation policy and historical 0.2.1 Release Please bootstrap."""

    def test_patch_minor_and_breaking_version_calculation(self):
        self.assertEqual(calculate_next_version("0.2.1", ["fix: harden matrix check"]), "0.2.2")
        self.assertEqual(calculate_next_version("0.2.1", ["feat: add multi-tenant policy"]), "0.3.0")
        self.assertEqual(calculate_next_version("0.2.1", ["feat!: change scan output schema"]), "0.3.0")
        self.assertEqual(
            calculate_next_version("0.2.1", ["fix: tweak\n\nBREAKING CHANGE: alters JSON report"]),
            "0.3.0",
        )
        self.assertEqual(calculate_next_version("1.2.3", ["feat!: drop legacy format"]), "2.0.0")
        self.assertEqual(
            calculate_next_version("0.2.1", ["fix: minor patch", "feat: new probe"]),
            "0.3.0",
        )

    def test_non_releasing_commit_types_produce_no_release(self):
        non_releasing = [
            "docs: update quickstart notes",
            "test: add regression fixture",
            "ci: cache pip wheels",
            "chore: tidy ignore file",
            "refactor: extract helper",
            "style: format test module",
            "build: update dev config",
        ]
        self.assertIsNone(calculate_next_version("0.2.1", non_releasing))

    def test_release_please_config_and_manifest_bootstrap_from_0_2_1(self):
        config = json.loads((REPO_ROOT / "release-please-config.json").read_text(encoding="utf-8"))
        manifest = json.loads((REPO_ROOT / ".release-please-manifest.json").read_text(encoding="utf-8"))

        canonical = read_canonical_version(REPO_ROOT)
        parse_semver(canonical)
        self.assertEqual(manifest["."], canonical)
        self.assertEqual(config["bootstrap-sha"], "8aca876c46ca6cafdf0cf5362d4d814cbc6461e4")
        self.assertTrue(config["include-v-in-tag"])
        self.assertTrue(config["bump-minor-pre-major"])
        self.assertFalse(config["bump-patch-for-minor-pre-major"])
        self.assertTrue(config["skip-github-release"])
        core_init = (REPO_ROOT / "core" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn("# x-release-please-version", core_init)
        hidden_types = {s["type"] for s in config["changelog-sections"] if s.get("hidden")}
        self.assertTrue({"docs", "test", "ci", "chore", "refactor", "style", "build"}.issubset(hidden_types))

    def test_historical_and_future_tag_compatibility(self):
        self.assertEqual(resolve_expected_tag("0.2.0"), "0.2.0")
        self.assertEqual(resolve_expected_tag("0.2.1"), "0.2.1")
        self.assertEqual(resolve_expected_tag("0.2.2"), "v0.2.2")
        self.assertEqual(resolve_expected_tag("0.3.0"), "v0.3.0")
        self.assertEqual(resolve_expected_tag("1.0.0"), "v1.0.0")

        self.assertEqual(normalize_tag_to_version("v0.1.0"), "0.1.0")
        self.assertEqual(normalize_tag_to_version("0.2.0"), "0.2.0")
        self.assertEqual(normalize_tag_to_version("0.2.1"), "0.2.1")
        self.assertEqual(normalize_tag_to_version("v0.2.2"), "0.2.2")

        for bad in ("main", "0.2.2", "v1.0", "", "latest"):
            with self.assertRaises(ValueError):
                normalize_tag_to_version(bad)


class TestVersionSynchronization(unittest.TestCase):
    """Verify canonical single-source version sync across installer, manifest, and docs."""

    def test_sync_references_transitions_cleanly_to_prefixed_0_2_2(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            _create_synthetic_repo(repo, version="0.2.1")
            sync_release_references(repo)
            (repo / "core" / "__init__.py").write_text(
                '__version__ = "0.2.2"  # x-release-please-version\n', encoding="utf-8"
            )
            (repo / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [0.2.2] - 2026-12-20\n\n### Bug Fixes\n- fix thing\n\n## [0.2.1] - 2026-12-14\n",
                encoding="utf-8",
            )

            # Out of sync before sync_release_references
            self.assertNotEqual(check_release_sync(repo), [])

            changed = sync_release_references(repo)
            self.assertGreaterEqual(len(changed), 5)
            self.assertEqual(check_release_sync(repo), [])

            install_sh = (repo / "install.sh").read_text(encoding="utf-8")
            readme = (repo / "README.md").read_text(encoding="utf-8")
            home = (repo / "wiki/Home.md").read_text(encoding="utf-8")
            quick = (repo / "wiki/Quickstart.md").read_text(encoding="utf-8")
            sidebar = (repo / "wiki/_Sidebar.md").read_text(encoding="utf-8")
            catalog_md = (repo / "probes/cves/CVE_CATALOG.md").read_text(encoding="utf-8")

            self.assertIn('DEFAULT_FIREDAMP_REF="v0.2.2"', install_sh)
            self.assertIn("https://raw.githubusercontent.com/pr60t/firedamp/v0.2.2/install.sh", readme)
            self.assertIn("`526` tests in the `0.2.1` release suite", readme)
            self.assertIn("https://raw.githubusercontent.com/pr60t/firedamp/v0.2.2/install.sh", home)
            self.assertIn("https://raw.githubusercontent.com/pr60t/firedamp/v0.2.2/install.sh", quick)
            self.assertIn("**Firedamp v0.2.2**", sidebar)
            self.assertIn("**Forensic Audit Edition (Firedamp `0.2.2`)**", catalog_md)

            # Rewording a required anchor must fail closed instead of silently skipping
            (repo / "wiki/_Sidebar.md").write_text("# Broken Sidebar\n", encoding="utf-8")
            errs = check_release_sync(repo)
            self.assertTrue(any("_Sidebar.md" in e for e in errs))

    def test_changelog_h2_and_h3_headers_supported(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            _create_synthetic_repo(repo, version="0.2.2")
            sync_release_references(repo)
            (repo / "CHANGELOG.md").write_text(
                "# Changelog\n\n### [0.2.2] - 2026-12-20\n\n- patch item\n\n## [0.2.1] - 2026-12-14\n\n- prev\n",
                encoding="utf-8",
            )
            self.assertEqual(check_release_sync(repo), [])
            section = _extract_changelog_section(repo, "0.2.2")
            self.assertIn("### [0.2.2]", section)
            self.assertIn("patch item", section)
            self.assertNotIn("prev", section)

    def test_detect_release_commit_checks_actual_version_bump(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            _create_synthetic_repo(repo, version="0.2.1")
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore: baseline 0.2.1"], cwd=repo, check=True)

            # Metadata comment touch without version value bump must NOT trigger release
            (repo / "CHANGELOG.md").write_text("# Changelog\n\n## [0.2.1] - 2026-12-14\n\nnote\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "docs: update changelog"], cwd=repo, check=True)
            docs_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            self.assertFalse(commit_modifies_release_version(repo, docs_sha))

            # Version bump 0.2.1 -> 0.2.2 MUST trigger release
            (repo / "core" / "__init__.py").write_text(
                '__version__ = "0.2.2"  # x-release-please-version\n', encoding="utf-8"
            )
            (repo / ".release-please-manifest.json").write_text('{\n  ".": "0.2.2"\n}\n', encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore(main): release 0.2.2"], cwd=repo, check=True)
            rel_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            self.assertTrue(commit_modifies_release_version(repo, rel_sha))


class TestMandatoryPublicationGates(unittest.TestCase):
    """Verify fail-closed publication gates, provenance reuse rules, and recovery."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmpdir.name)
        _create_synthetic_repo(self.repo, version="0.2.1")
        sync_release_references(self.repo)
        self.sec_digest = compute_security_digest(self.repo)
        self.cand_sha = "a" * 40
        self.cand_tree = "b" * 40

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_missing_or_failed_ci_blocks_publication(self):
        ci = _passing_ci_checks()
        del ci["Test & Package (Python 3.11)"]
        live = _passing_live_validation(
            source_commit_sha=self.cand_sha,
            source_tree_sha=self.cand_tree,
            security_digest=self.sec_digest,
        )
        res = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live,
        )
        self.assertFalse(res.passed)
        self.assertEqual(res.checks["ci_checks"], "FAIL")

        ci2 = _passing_ci_checks()
        ci2["CLI Dry-Run Simulation Smoke Check"]["conclusion"] = "failure"
        res2 = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci2,
            live_validation=live,
        )
        self.assertFalse(res2.passed)
        self.assertEqual(res2.checks["ci_checks"], "FAIL")

    def test_missing_incomplete_or_stale_live_validation_blocks_publication(self):
        ci = _passing_ci_checks()

        # Missing live validation
        res_missing = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=None,
        )
        self.assertFalse(res_missing.passed)
        self.assertEqual(res_missing.checks["live_validation"], "FAIL")

        # Incomplete CVE probe (missing baseline / cleanup / inconclusive)
        live_bad_cve = _passing_live_validation(
            source_commit_sha=self.cand_sha,
            source_tree_sha=self.cand_tree,
            security_digest=self.sec_digest,
        )
        live_bad_cve["cves"]["CVE-2026-45398"]["status"] = "INCONCLUSIVE"
        res_cve = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live_bad_cve,
        )
        self.assertFalse(res_cve.passed)

        # Stale live validation with security-sensitive file change must NOT reuse
        live_old = _passing_live_validation(
            source_commit_sha="0" * 40,
            source_tree_sha="1" * 40,
            security_digest="9" * 64,
        )
        res_stale = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live_old,
            changed_files_since_validated=["probes/cves/cve_2026_28788.py"],
        )
        self.assertFalse(res_stale.passed)
        self.assertEqual(res_stale.checks["live_validation"], "FAIL")

    def test_conservative_reuse_allowed_only_for_docs_and_version_metadata(self):
        ci = _passing_ci_checks()
        live_prior = _passing_live_validation(
            source_commit_sha="0" * 40,
            source_tree_sha="1" * 40,
            security_digest=self.sec_digest,
        )

        # Docs + version metadata only + matching security_digest -> PASS (reused_unchanged_security_tree)
        res_docs = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live_prior,
            changed_files_since_validated=["README.md", "CHANGELOG.md", "core/__init__.py", "install.sh"],
            changed_hunks_since_validated={
                "core/__init__.py": ['__version__ = "0.2.2"  # x-release-please-version'],
                "install.sh": ['DEFAULT_FIREDAMP_REF="v0.2.2"'],
            },
        )
        self.assertTrue(res_docs.passed, res_docs.errors)
        self.assertEqual(res_docs.evidence_mode, "reused_unchanged_security_tree")

        # Sneaking a workflow/script or installer logic edit blocks reuse
        ok, disallowed = is_reuse_eligible_diff(
            ["README.md", "install.sh"],
            {"install.sh": ['rm -rf /tmp/something']},
        )
        self.assertFalse(ok)
        self.assertTrue(any("install.sh" in d for d in disallowed))

        res_code = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live_prior,
            changed_files_since_validated=["scripts/release_manager.py"],
        )
        self.assertFalse(res_code.passed)

    def test_tag_conflict_release_conflict_and_duplicate_prevention(self):
        ci = _passing_ci_checks()
        live = _passing_live_validation(
            source_commit_sha=self.cand_sha,
            source_tree_sha=self.cand_tree,
            security_digest=self.sec_digest,
        )

        # Existing tag points elsewhere -> fail closed
        res_tag_conflict = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live,
            existing_tag_sha="c" * 40,
        )
        self.assertFalse(res_tag_conflict.passed)
        self.assertEqual(res_tag_conflict.checks["tag_and_release_state"], "FAIL")

        # Existing release without matching tag -> fail closed
        res_rel_conflict = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live,
            existing_tag_sha=None,
            existing_release={"assets": []},
            allow_recovery=True,
        )
        self.assertFalse(res_rel_conflict.passed)

        # Duplicate publish prevented unless recovery enabled, and complete release becomes no-op
        res_dup = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live,
            existing_tag_sha=self.cand_sha,
            existing_release={
                "draft": False,
                "assets": ["firedamp-0.2.1-py3-none-any.whl", "firedamp-0.2.1.tar.gz", "SHA256SUMS.txt"],
            },
            allow_recovery=False,
        )
        self.assertFalse(res_dup.passed)

        res_already = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live,
            existing_tag_sha=self.cand_sha,
            existing_release={
                "draft": False,
                "assets": ["firedamp-0.2.1-py3-none-any.whl", "firedamp-0.2.1.tar.gz", "SHA256SUMS.txt"],
            },
            allow_recovery=True,
        )
        self.assertTrue(res_already.passed)
        self.assertEqual(res_already.publish_action, "already_published")

    def test_source_tree_mismatch_and_interrupted_recovery(self):
        ci = _passing_ci_checks()
        live = _passing_live_validation(
            source_commit_sha=self.cand_sha,
            source_tree_sha=self.cand_tree,
            security_digest=self.sec_digest,
        )

        # Prepare valid dummy dist bundle
        dist_dir = self.repo / "dist"
        dist_dir.mkdir()
        whl = dist_dir / "firedamp-0.2.1-py3-none-any.whl"
        tar = dist_dir / "firedamp-0.2.1.tar.gz"
        whl.write_bytes(b"wheel-bytes")
        tar.write_bytes(b"tar-bytes")
        (dist_dir / "SHA256SUMS.txt").write_text(
            f"{compute_sha256_file(tar)}  {tar.name}\n{compute_sha256_file(whl)}  {whl.name}\n",
            encoding="utf-8",
        )

        # Simulated interrupted state: tag & draft release exist, wheel uploaded, tar & sums missing
        existing_rel = {"draft": True, "assets": [whl.name]}
        gate = evaluate_publication_gates(
            repo_root=self.repo,
            candidate_sha=self.cand_sha,
            candidate_tree_sha=self.cand_tree,
            ci_checks=ci,
            live_validation=live,
            existing_tag_sha=self.cand_sha,
            existing_release=existing_rel,
            allow_recovery=True,
        )
        self.assertTrue(gate.passed, gate.errors)
        self.assertEqual(gate.publish_action, "recover_assets")

        calls: list[tuple[str, Any]] = []

        # Source tree mismatch MUST fail closed before touching anything
        with self.assertRaises(ValueError):
            execute_release_publish(
                gate_result=gate,
                dist_dir=dist_dir,
                candidate_sha=self.cand_sha,
                expected_tree_sha=self.cand_tree,
                actual_tree_sha="f" * 40,
                release_title="Firedamp 0.2.1",
                release_notes="notes",
                existing_release=existing_rel,
                existing_tag_sha=self.cand_sha,
                create_tag_fn=lambda *a: calls.append(("tag", a)),
                create_release_fn=lambda *a: calls.append(("release", a)),
                upload_asset_fn=lambda *a: calls.append(("upload", a)),
                publish_draft_fn=lambda *a: calls.append(("publish_draft", a)),
            )
        self.assertEqual(calls, [])

        # Recovery uploads ONLY missing assets (never recreates tag/release or overwrites wheel)
        report = execute_release_publish(
            gate_result=gate,
            dist_dir=dist_dir,
            candidate_sha=self.cand_sha,
            expected_tree_sha=self.cand_tree,
            actual_tree_sha=self.cand_tree,
            release_title="Firedamp 0.2.1",
            release_notes="notes",
            existing_release=existing_rel,
            existing_tag_sha=self.cand_sha,
            create_tag_fn=lambda *a: calls.append(("tag", a)),
            create_release_fn=lambda *a: calls.append(("release", a)),
            upload_asset_fn=lambda t, p: calls.append(("upload", p.name)),
            publish_draft_fn=lambda t: calls.append(("publish_draft", t)),
        )
        self.assertFalse(report["created_tag"])
        self.assertFalse(report["created_release"])
        self.assertEqual(report["skipped_assets"], [whl.name])
        self.assertEqual(report["uploaded_assets"], ["SHA256SUMS.txt", tar.name])
        self.assertIn(("publish_draft", "0.2.1"), calls)

        to_up, skipped = plan_asset_uploads(["a", "b", "c"], ["b"])
        self.assertEqual(to_up, ["a", "c"])
        self.assertEqual(skipped, ["b"])

    def test_failed_artifact_verification_blocks_bundle(self):
        dist_dir = self.repo / "bad_dist"
        dist_dir.mkdir()
        whl = dist_dir / "firedamp-0.2.1-py3-none-any.whl"
        tar_path = dist_dir / "firedamp-0.2.1.tar.gz"

        with zipfile.ZipFile(whl, "w") as zf:
            zf.writestr("firedamp-0.2.1.dist-info/METADATA", "Metadata-Version: 2.1\nName: firedamp\nVersion: 0.2.1\n")
            zf.writestr("probes/cves/cve_catalog.json", "{}")
            zf.writestr(".env", "SECRET=leaked")

        import tarfile
        with tarfile.open(tar_path, "w:gz") as tf:
            info = tarfile.TarInfo("firedamp-0.2.1/PKG-INFO")
            data = b"Metadata-Version: 2.1\nName: firedamp\nVersion: 0.2.1\n"
            info.size = len(data)
            import io
            tf.addfile(info, io.BytesIO(data))

        with self.assertRaises(ValueError):
            verify_artifact_bundle(dist_dir, "0.2.1", run_isolated_install=False)

        # Tampered checksum fails closed
        bad_sums = dist_dir / "SHA256SUMS.txt"
        bad_sums.write_text(f"{'0' * 64}  {tar_path.name}\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            verify_checksums_file(bad_sums, dist_dir)


class TestWorkflowIntegrityAndInstallerRelocation(unittest.TestCase):
    """Verify GitHub workflow security controls and real local installer relocation."""

    def test_all_workflows_pin_immutable_shas_and_least_privilege(self):
        workflows = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertGreaterEqual(len(workflows), 6)
        sha_pin_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")

        for wf_path in workflows:
            doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
            self.assertIn("concurrency", doc, f"{wf_path.name} missing concurrency control")
            self.assertEqual(
                doc.get("permissions", {}).get("contents"),
                "read",
                f"{wf_path.name} top-level contents permission must default to read",
            )
            for job_name, job in doc.get("jobs", {}).items():
                for step in job.get("steps", []):
                    uses = step.get("uses")
                    if uses and not uses.startswith("./"):
                        self.assertRegex(
                            uses,
                            sha_pin_re,
                            f"{wf_path.name}:{job_name} uses unpinned action {uses!r}",
                        )

        rel_please = (REPO_ROOT / ".github" / "workflows" / "release-please.yml").read_text(encoding="utf-8")
        rel_pub = (REPO_ROOT / ".github" / "workflows" / "release-publish.yml").read_text(encoding="utf-8")
        self.assertIn("github.ref == 'refs/heads/main'", rel_please)
        self.assertNotIn("[skip ci]", rel_please)
        self.assertIn("uses: ./.github/workflows/ci.yml", rel_please)
        self.assertIn("github.ref == 'refs/heads/main'", rel_pub)
        self.assertIn("needs.verify-ci.result == 'success'", rel_pub)
        self.assertIn("needs.verify-smoke.result == 'success'", rel_pub)
        self.assertIn("--allow-recovery", rel_pub)
        self.assertIn("uses: ./.github/workflows/ci.yml", rel_pub)
        self.assertIn("verify-tag", (REPO_ROOT / "scripts" / "release_manager.py").read_text(encoding="utf-8"))

        action_doc = yaml.safe_load(
            (REPO_ROOT / ".github" / "actions" / "firedamp-scan" / "action.yml").read_text(encoding="utf-8")
        )
        for step in action_doc["runs"]["steps"]:
            uses = step.get("uses")
            if uses and not uses.startswith("./"):
                self.assertRegex(uses, sha_pin_re, f"action.yml uses unpinned action {uses!r}")

        manifest_in = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn(".github/actions/firedamp-scan/action.yml", manifest_in)

        ci_doc = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        audit_doc = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "audit.yml").read_text(encoding="utf-8"))
        ci_job_name = ci_doc["jobs"]["test-and-package"]["name"]
        smoke_job_name = audit_doc["jobs"]["simulation-smoke"]["name"]
        for py_ver in ci_doc["jobs"]["test-and-package"]["strategy"]["matrix"]["python-version"]:
            self.assertIn(ci_job_name.replace("${{ matrix.python-version }}", py_ver), REQUIRED_CI_CHECKS)
        self.assertIn(smoke_job_name, REQUIRED_CI_CHECKS)

    def test_installer_relocates_venv_shebang_after_atomic_rename(self):
        """Verify install.sh rewrites direct shebangs, long-path sh trampolines, and activate scripts."""
        install_sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('old_shebang = f"#!{old_venv}/".encode("utf-8")', install_sh)
        self.assertIn('new_shebang = f"#!{new_venv}/".encode("utf-8")', install_sh)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            staging_dir = root / (".firedamp-install-staging." + "x" * 110)
            target_dir = root / "final_install"
            publish_venv = staging_dir / "payload" / "venv"
            (publish_venv / "bin").mkdir(parents=True)
            sp = publish_venv / "lib" / "python3.12" / "site-packages"
            sp.mkdir(parents=True)

            script = publish_venv / "bin" / "firedamp"
            script.write_text(f"#!{staging_dir}/venv/bin/python3\nprint('ok')\n", encoding="utf-8")
            trampoline = publish_venv / "bin" / "firedamp-long"
            trampoline.write_text(
                f"#!/bin/sh\n'''exec' '{staging_dir}/venv/bin/python3' \"$0\" \"$@\"\n' '''\nprint('ok')\n",
                encoding="utf-8",
            )
            activate = publish_venv / "bin" / "activate"
            activate.write_text(f"VIRTUAL_ENV='{staging_dir}/venv'\nexport VIRTUAL_ENV\n", encoding="utf-8")
            pth = sp / "__editable__.firedamp.pth"
            pth.write_text(f"{staging_dir}/repo\n", encoding="utf-8")

            reloc_match = re.search(
                r"# Relocate virtualenv shebangs.*?python3 -c '\n(.*?)\n' \"\$STAGING_DIR\"",
                install_sh,
                re.DOTALL,
            )
            self.assertIsNotNone(reloc_match)
            res = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    reloc_match.group(1),
                    str(staging_dir),
                    str(target_dir),
                    str(publish_venv),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res.returncode, 0)
            self.assertTrue(script.read_text(encoding="utf-8").startswith(f"#!{target_dir}/venv/bin/python3\n"))
            self.assertIn(f"'{target_dir}/venv/bin/python3'", trampoline.read_text(encoding="utf-8"))
            self.assertIn(f"VIRTUAL_ENV='{target_dir}/venv'", activate.read_text(encoding="utf-8"))
            self.assertEqual(pth.read_text(encoding="utf-8").strip(), f"{target_dir}/repo")


class TestSecurityAndApiHardening(unittest.TestCase):
    """Verify GitHub API provenance verification, CI override safety, and CLI/packaging hardening."""

    def test_provenance_file_cannot_reuse_and_ref_injection_is_blocked(self):
        ok_prov, disallowed_prov = is_reuse_eligible_diff(["release-provenance.json"])
        self.assertFalse(ok_prov)
        self.assertIn("release-provenance.json", disallowed_prov)

        ok_cmd, disallowed_cmd = is_reuse_eligible_diff(
            ["install.sh"],
            {"install.sh": ['DEFAULT_FIREDAMP_REF="0.2.1$(id)"']},
        )
        self.assertFalse(ok_cmd)
        self.assertTrue(any("install.sh" in d for d in disallowed_cmd))

    def test_require_github_live_verification_blocks_unverified_provenance(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            _create_synthetic_repo(repo, version="0.2.1")
            sync_release_references(repo)
            live = _passing_live_validation(
                source_commit_sha="a" * 40,
                source_tree_sha="b" * 40,
                security_digest=compute_security_digest(repo),
            )
            res = evaluate_publication_gates(
                repo_root=repo,
                candidate_sha="a" * 40,
                candidate_tree_sha="b" * 40,
                ci_checks=_passing_ci_checks(),
                live_validation=live,
                require_github_live_verification=True,
            )
            self.assertFalse(res.passed)
            self.assertEqual(res.checks["live_validation"], "FAIL")

            # Unverified provenance in diff still fails reuse even if security_digest matches
            res_unverified_diff = evaluate_publication_gates(
                repo_root=repo,
                candidate_sha="a" * 40,
                candidate_tree_sha="b" * 40,
                ci_checks=_passing_ci_checks(),
                live_validation=dict(live, source_commit_sha="0" * 40, source_tree_sha="1" * 40),
                changed_files_since_validated=["release-provenance.json", "CHANGELOG.md"],
                require_github_live_verification=False,
            )
            self.assertFalse(res_unverified_diff.passed)

            # Once verified against GitHub Actions API, committing release-provenance.json + docs/version still qualifies for reuse
            res_verified_diff = evaluate_publication_gates(
                repo_root=repo,
                candidate_sha="a" * 40,
                candidate_tree_sha="b" * 40,
                ci_checks=_passing_ci_checks(),
                live_validation=dict(
                    live,
                    source_commit_sha="0" * 40,
                    source_tree_sha="1" * 40,
                    github_api_verified=True,
                ),
                changed_files_since_validated=["release-provenance.json", "CHANGELOG.md"],
                require_github_live_verification=True,
            )
            self.assertTrue(res_verified_diff.passed, res_verified_diff.errors)
            self.assertEqual(res_verified_diff.evidence_mode, "reused_unchanged_security_tree")

    def test_run_gh_json_decodes_concatenated_paginated_json(self):
        from unittest.mock import patch

        fake_stdout = '{"jobs": [{"id": 1}]}\n{"jobs": [{"id": 2}]}\n'
        completed = subprocess.CompletedProcess(["gh", "api"], 0, stdout=fake_stdout, stderr="")
        with patch("subprocess.run", return_value=completed):
            pages = _run_gh_json(["api", "--paginate", "repos/pr60t/firedamp/actions/runs/1/jobs"])
        self.assertEqual(pages, [{"jobs": [{"id": 1}]}, {"jobs": [{"id": 2}]}])

    def test_github_api_live_validation_and_ci_pagination_and_override_blocking(self):
        from unittest.mock import patch

        live = _passing_live_validation(
            source_commit_sha="a" * 40,
            source_tree_sha="b" * 40,
            security_digest="c" * 64,
            run_id="49283584941",
        )
        live["validation_repository"] = "pr60t/firedamp-validation"

        def fake_gh(args):
            path = args[-1]
            if path == "repos/pr60t/firedamp-validation/actions/runs/49283584941":
                return {
                    "path": ".github/workflows/live-validation.yml",
                    "status": "completed",
                    "conclusion": "success",
                    "head_sha": "a" * 40,
                }
            if "/jobs" in path:
                return [
                    {
                        "jobs": [
                            {"id": i + 1, "name": f"Live Container Validation ({cve})", "status": "completed", "conclusion": "success"}
                            for i, cve in enumerate(REQUIRED_LIVE_CVES)
                        ]
                    }
                ]
            if "/artifacts" in path:
                return [
                    {
                        "artifacts": [
                            {"name": f"firedamp-live-evidence-{cve}-49283584941", "expired": False}
                            for cve in REQUIRED_LIVE_CVES
                        ]
                    }
                ]
            if "/check-runs" in path:
                return [
                    {
                        "check_runs": [
                            {"id": 1, "name": "Test & Package (Python 3.10)", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-14T10:00:00Z"},
                        ]
                    },
                    {
                        "check_runs": [
                            {"id": 2, "name": "Verify Required CI / Test & Package (Python 3.10)", "status": "completed", "conclusion": "success", "completed_at": "2026-12-14T10:05:00Z"},
                            {"id": 3, "name": "Test & Package (Python 3.11)", "status": "completed", "conclusion": "failure", "completed_at": "2026-12-14T10:06:00Z"},
                        ]
                    },
                ]
            raise AssertionError(f"Unexpected gh path: {path}")

        with patch("scripts.release_manager._run_gh_json", side_effect=fake_gh):
            verified = _verify_live_validation_via_github(live, allowed_repos={"pr60t/firedamp-validation"})
            self.assertTrue(verified["github_api_verified"])

            untrusted = dict(live, validation_repository="attacker/evil-validation")
            with self.assertRaises(ValueError):
                _verify_live_validation_via_github(untrusted, allowed_repos={"pr60t/firedamp-validation"})

            ci_map = _fetch_ci_checks_from_github("pr60t/firedamp", "a" * 40)
            self.assertEqual(ci_map["Test & Package (Python 3.10)"]["conclusion"], "success")
            self.assertEqual(ci_map["Test & Package (Python 3.11)"]["conclusion"], "failure")
            with self.assertRaises(ValueError):
                _merge_ci_check_overrides(
                    ci_map,
                    {"Test & Package (Python 3.11)": {"status": "completed", "conclusion": "success"}},
                )

    def test_archive_traversal_env_variants_and_execute_fresh_publish(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            dist_dir = root / "dist"
            dist_dir.mkdir()
            whl = dist_dir / "firedamp-0.2.1-py3-none-any.whl"
            tar_path = dist_dir / "firedamp-0.2.1.tar.gz"
            with zipfile.ZipFile(whl, "w") as zf:
                zf.writestr("firedamp-0.2.1.dist-info/METADATA", "Metadata-Version: 2.1\nName: firedamp\nVersion: 0.2.1\n")
                zf.writestr("probes/cves/cve_catalog.json", "{}")
                zf.writestr("firedamp/.env.local", "TOKEN=secret")
            import tarfile, io
            with tarfile.open(tar_path, "w:gz") as tf:
                info = tarfile.TarInfo("firedamp-0.2.1/PKG-INFO")
                data = b"Metadata-Version: 2.1\nName: firedamp\nVersion: 0.2.1\n"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(ValueError):
                verify_artifact_bundle(dist_dir, "0.2.1", run_isolated_install=False)

            bad_sums = dist_dir / "SHA256SUMS.txt"
            bad_sums.write_text(f"{'a' * 64}  ../evil.whl\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_checksums_file(bad_sums, dist_dir)

            # Fresh publish path + render_release_notes
            _create_synthetic_repo(root, version="0.2.1")
            sync_release_references(root)
            clean_dist = root / "clean_dist"
            clean_dist.mkdir()
            whl2 = clean_dist / "firedamp-0.2.1-py3-none-any.whl"
            tar2 = clean_dist / "firedamp-0.2.1.tar.gz"
            whl2.write_bytes(b"whl")
            tar2.write_bytes(b"tar")
            (clean_dist / "SHA256SUMS.txt").write_text(
                f"{compute_sha256_file(tar2)}  {tar2.name}\n{compute_sha256_file(whl2)}  {whl2.name}\n",
                encoding="utf-8",
            )
            live = _passing_live_validation(
                source_commit_sha="a" * 40,
                source_tree_sha="b" * 40,
                security_digest=compute_security_digest(root),
            )
            gate = evaluate_publication_gates(
                repo_root=root,
                candidate_sha="a" * 40,
                candidate_tree_sha="b" * 40,
                ci_checks=_passing_ci_checks(),
                live_validation=live,
            )
            self.assertTrue(gate.passed, gate.errors)
            notes = render_release_notes(root, "0.2.1", "0.2.1", "a" * 40, "b" * 40, gate, live)
            self.assertIn("Release Provenance & Verification", notes)
            calls = []
            pub = execute_release_publish(
                gate_result=gate,
                dist_dir=clean_dist,
                candidate_sha="a" * 40,
                expected_tree_sha="b" * 40,
                actual_tree_sha="b" * 40,
                release_title="Firedamp 0.2.1",
                release_notes=notes,
                existing_release=None,
                existing_tag_sha=None,
                create_tag_fn=lambda *a: calls.append(("tag", a)),
                create_release_fn=lambda *a: calls.append(("release", a)),
                upload_asset_fn=lambda *a: calls.append(("upload", a)),
            )
            self.assertTrue(pub["created_tag"])
            self.assertTrue(pub["created_release"])

    def test_cli_subcommands_and_dirty_tree_fail_closed(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            _create_synthetic_repo(repo, version="0.2.1")
            sync_release_references(repo)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore: baseline"], cwd=repo, check=True)
            base_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            (repo / "core" / "__init__.py").write_text(
                '__version__ = "0.2.2"  # x-release-please-version\n', encoding="utf-8"
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore(main): release 0.2.2"], cwd=repo, check=True)

            (repo / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [0.2.2] - 2026-12-20\n\n- fix\n", encoding="utf-8"
            )
            sync_release_references(repo)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", "chore(release): synchronize installer and docs version references"],
                cwd=repo,
                check=True,
            )
            tip_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            self.assertTrue(commit_modifies_release_version(repo, tip_sha, before_sha=base_sha))
            self.assertTrue(commit_modifies_release_version(repo, tip_sha))

            self.assertEqual(release_manager_main(["--repo-root", str(repo), "resolve-tag"]), 0)
            self.assertEqual(release_manager_main(["--repo-root", str(repo), "check-sync"]), 0)

            with patch("scripts.release_manager._fetch_tag_commit_sha", return_value=None), patch(
                "scripts.release_manager._fetch_github_release", return_value=None
            ):
                self.assertEqual(
                    release_manager_main(
                        ["--repo-root", str(repo), "detect-release", "--repo", "pr60t/firedamp", "--commit-sha", tip_sha]
                    ),
                    0,
                )

            # Dirty working tree must fail closed before publish-release builds artifacts
            (repo / "UNTRACKED_LEAK.txt").write_text("dirty", encoding="utf-8")
            tree_sha = subprocess.run(
                ["git", "rev-parse", f"{tip_sha}^{{tree}}"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            prov_path = repo / "release-provenance.json"
            prov_path.write_text(
                json.dumps(
                    _passing_live_validation(
                        source_commit_sha=tip_sha,
                        source_tree_sha=tree_sha,
                        security_digest=compute_security_digest(repo),
                    )
                ),
                encoding="utf-8",
            )
            ci_json = repo / "ci.json"
            ci_json.write_text(json.dumps(_passing_ci_checks()), encoding="utf-8")
            with patch("scripts.release_manager._fetch_ci_checks_from_github", return_value={}), patch(
                "scripts.release_manager._verify_live_validation_via_github",
                side_effect=lambda p, **_: dict(p, github_api_verified=True),
            ), patch("scripts.release_manager._fetch_tag_commit_sha", return_value=None), patch(
                "scripts.release_manager._fetch_github_release", return_value=None
            ):
                with self.assertRaises(ValueError):
                    release_manager_main(
                        [
                            "--repo-root",
                            str(repo),
                            "publish-release",
                            "--repo",
                            "pr60t/firedamp",
                            "--commit-sha",
                            tip_sha,
                            "--dist-dir",
                            str(repo / "dist"),
                            "--provenance",
                            str(prov_path),
                            "--ci-checks-json",
                            str(ci_json),
                            "--dry-run",
                        ]
                    )


if __name__ == "__main__":
    unittest.main()
