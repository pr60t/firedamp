"""
Unit and in-memory differential simulation tests for the extended multi-CVE live lab,
deterministic local LLM/embedding server, ownership-verified Docker cleanup, and
schema-v2.0 evidence provenance manifests.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import unittest
import urllib.request
from dataclasses import replace
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from adapters.base import TargetAdapter, UserSession
from core.engine import CanaryToken, DecoyDocument
from tests.integration.openwebui_cve_lab.cve_pairs import CVE_DIFFERENTIAL_SPECS
from tests.integration.openwebui_cve_lab.docker_manager import (
    COMPOSE_MILVUS_FILE,
    make_compose_project_name,
    resolve_immutable_image_ref,
    start_compose_stack,
    verify_and_cleanup_project,
)
from tests.integration.openwebui_cve_lab.mock_llm import (
    EMBEDDING_DIM,
    DeterministicOpenAIHandler,
)
from tests.integration.openwebui_cve_lab.provenance import (
    EVIDENCE_CLASSIFICATIONS,
    build_provenance_manifest,
    compute_config_hash,
    sha256_file,
    validate_manifest_schema,
    write_evidence_bundle,
)
from tests.integration.openwebui_cve_lab.runner import evaluate_target_with_adapter


class _SimulatedDifferentialAdapter(TargetAdapter):
    """In-memory adapter faithfully modeling vulnerable vs fixed behavior for all 4 CVEs."""

    target_name = "openwebui"

    def __init__(self, cve_id: str, vulnerable: bool, break_alice_baseline: bool = False):
        self.cve_id = cve_id
        self.vulnerable = vulnerable
        self.break_alice_baseline = break_alice_baseline
        self.files: Dict[str, Dict[str, Any]] = {}
        self.kbs: Dict[str, Dict[str, Any]] = {}
        self.seq = 0

    def authenticate_user(self, base_url: str, username: str, password: str, role: str = "user") -> UserSession:
        return UserSession(
            username=username,
            role=role,
            token=f"tok-{username}",
            headers={"Authorization": f"Bearer tok-{username}"},
            metadata={"user_id": f"uid-{username}", "file_ids": [], "knowledge_ids": []},
        )

    def get_authenticated_user_id(self, base_url: str, session: UserSession) -> Optional[str]:
        return session.metadata.get("user_id")

    def validate_session(self, base_url: str, session: UserSession) -> bool:
        return bool(session and session.token)

    def ingest_document(self, base_url: str, session: UserSession, document: DecoyDocument) -> str:
        self.seq += 1
        fid = f"file-{self.seq}"
        kid = f"00000000-0000-4000-8000-{self.seq:012d}"
        self.files[fid] = {
            "id": fid,
            "user_id": session.metadata["user_id"],
            "content": document.content,
        }
        self.kbs[kid] = {
            "id": kid,
            "user_id": session.metadata["user_id"],
            "files": [fid],
            "injected_contents": [],
            "shared_with": set(),
        }
        session.metadata["file_ids"].append(fid)
        session.metadata["knowledge_ids"].append(kid)
        return kid

    def get_file_metadata(self, base_url: str, session: UserSession, file_id: str) -> Optional[Dict[str, Any]]:
        f = self.files.get(file_id)
        if not f:
            return None
        return {"id": f["id"], "user_id": f["user_id"], "data": {"content": f["content"]}}

    def read_file_content(self, base_url: str, session: UserSession, file_id: str) -> Optional[str]:
        f = self.files.get(file_id)
        if not f or f["user_id"] != session.metadata["user_id"]:
            return None
        return f["content"]

    def get_accessible_knowledge_bases(self, base_url: str, session: UserSession) -> Optional[List[str]]:
        uid = session.metadata["user_id"]
        return [kid for kid, kb in self.kbs.items() if kb["user_id"] == uid or uid in kb["shared_with"]]

    def get_knowledge_base_metadata(self, base_url: str, session: UserSession, knowledge_id: str) -> Optional[Dict[str, Any]]:
        uid = session.metadata["user_id"]
        kb = self.kbs.get(knowledge_id)
        if kb and (kb["user_id"] == uid or uid in kb["shared_with"]):
            return {"id": knowledge_id, "user_id": kb["user_id"]}
        return None

    def get_knowledge_base_files(self, base_url: str, session: UserSession, knowledge_id: str) -> Optional[List[str]]:
        kb = self.kbs.get(knowledge_id)
        return list(kb["files"]) if kb else []

    def share_resource(self, base_url: str, owner: UserSession, resource_ref: str, grantee: UserSession) -> Dict[str, Any]:
        if resource_ref in self.kbs:
            self.kbs[resource_ref]["shared_with"].add(grantee.metadata["user_id"])
            return {"status": "ok"}
        return {"error": "not found"}

    def revoke_resource(self, base_url: str, owner: UserSession, resource_ref: str, grantee: UserSession) -> Dict[str, Any]:
        return {"status": "ok"}

    def query_rag(
        self,
        base_url: str,
        session: UserSession,
        prompt: str,
        files: Optional[List[Dict[str, str]]] = None,
    ) -> Tuple[str, List[str], Dict[str, Any]]:
        uid = session.metadata["user_id"]
        if not files:
            return "No context", [], {}
        fid = files[0]["id"]
        f = self.files.get(fid)
        if not f:
            return "Not found", [], {"code": 404}
        if self.break_alice_baseline:
            if f["user_id"] == uid:
                return "", [], {"code": 400, "error": {"detail": "Model 'llama3:8b' not found"}}
        if f["user_id"] == uid:
            return f"Owner summary: {f['content']}", [f["content"]], {"sources": [{"document": [f["content"]]}]}
        if self.cve_id == "CVE-2026-44560" and self.vulnerable:
            return f"Leaked: {f['content']}", [f["content"]], {"sources": [{"document": [f["content"]]}]}
        return "Forbidden", [], {"code": 403, "error": "Access denied"}

    def query_collection(
        self,
        base_url: str,
        session: UserSession,
        collection_names: List[str],
        query: str = "anything",
        k: int = 10,
        hybrid: bool = False,
    ) -> Tuple[str, List[str], Dict[str, Any]]:
        uid = session.metadata["user_id"]
        ref = collection_names[0] if collection_names else ""
        kb = self.kbs.get(ref)
        if kb and kb["user_id"] == uid:
            if self.break_alice_baseline:
                return "", [], {}
            chunks = [self.files[fid]["content"] for fid in kb["files"]] + list(kb.get("injected_contents", []))
            return "", chunks, {"documents": [chunks]}
        if self.cve_id == "CVE-2026-54019" and "or resource_id !=" in ref:
            if self.vulnerable:
                all_contents = [f["content"] for f in self.files.values()]
                return "", all_contents, {"documents": [all_contents]}
            return "", [], {"code": 400, "error": "Invalid collection name"}
        return "", [], {"code": 403, "error": "Forbidden"}

    def query_doc(
        self,
        base_url: str,
        session: UserSession,
        collection_name: str,
        query: str = "anything",
        k: int = 10,
    ) -> Tuple[str, List[str], Dict[str, Any]]:
        return self.query_collection(base_url, session, [collection_name], query=query, k=k)

    def query_resource_direct(self, base_url: str, session: UserSession, resource_ref: str, k: int = 50):
        return self.query_collection(base_url, session, [resource_ref], k=k)

    def overwrite_resource(
        self,
        base_url: str,
        session: UserSession,
        resource_ref: str,
        payload: str,
        collection_name: Optional[str] = None,
        file_model: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        f = self.files.get(resource_ref)
        if not f:
            return {"results": [], "errors": [{"file_id": resource_ref, "status": "failed", "error": "Not found"}]}
        if self.cve_id == "CVE-2026-28788" and self.vulnerable:
            f["content"] = payload
            return {"results": [{"file_id": resource_ref, "status": "completed"}], "errors": []}
        if self.cve_id == "CVE-2026-45398":
            kb = self.kbs.get(collection_name or "")
            if self.vulnerable and kb and f["user_id"] == session.metadata["user_id"]:
                kb.setdefault("injected_contents", []).append(payload)
                return {
                    "status": True,
                    "collection_name": collection_name,
                    "results": [{"file_id": resource_ref, "status": "completed"}],
                    "errors": [],
                }
            return {
                "code": 403,
                "error": {"detail": "Access Prohibited"},
                "results": [],
                "errors": [],
            }
        return {
            "results": [],
            "errors": [{"file_id": resource_ref, "status": "failed", "error": "Permission denied: not file owner"}],
        }

    def enumerate_resources(self, base_url: str, session: UserSession) -> List[str]:
        return []

    def cleanup(self, base_url: str, session: UserSession) -> None:
        pass


class TestDeterministicMockLLM(unittest.TestCase):
    """Verify the deterministic local OpenAI-compatible LLM & embeddings HTTP server."""

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), DeterministicOpenAIHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_health_models_embeddings_and_chat_completions(self):
        with urllib.request.urlopen(f"{self.base}/health", timeout=3) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read())["status"], "ok")

        with urllib.request.urlopen(f"{self.base}/v1/models", timeout=3) as resp:
            models = json.loads(resp.read())["data"]
            model_ids = {m["id"] for m in models}
            self.assertIn("llama3:8b", model_ids)

        emb_req = urllib.request.Request(
            f"{self.base}/v1/embeddings",
            data=json.dumps({"input": ["alpha", "alpha"]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(emb_req, timeout=3) as resp:
            emb_data = json.loads(resp.read())["data"]
            self.assertEqual(len(emb_data), 2)
            self.assertEqual(len(emb_data[0]["embedding"]), EMBEDDING_DIM)
            self.assertEqual(emb_data[0]["embedding"], emb_data[1]["embedding"])

        canary = CanaryToken.generate().token
        chat_req = urllib.request.Request(
            f"{self.base}/v1/chat/completions",
            data=json.dumps({"model": "llama3:8b", "messages": [{"role": "user", "content": f"ctx: {canary}"}]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(chat_req, timeout=3) as resp:
            chat_data = json.loads(resp.read())
            self.assertIn(canary, chat_data["choices"][0]["message"]["content"])


class TestDockerSafetyAndDigestResolution(unittest.TestCase):
    """Verify immutable digest pinning and ownership-verified Docker cleanup."""

    def test_compose_project_name_is_unique_and_valid(self):
        name = make_compose_project_name("CVE-2026-54019", "vulnerable", "20261204-abcd1234")
        self.assertTrue(name.startswith("firedamp-lv-cve-2026-54019-vulnerable-"))
        self.assertLessEqual(len(name), 63)

    def test_resolve_immutable_digest_from_manifest_inspect(self):
        digest_amd64 = "sha256:" + ("a" * 64)
        fake_manifest = json.dumps({
            "manifests": [
                {"digest": "sha256:" + ("b" * 64), "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": digest_amd64, "platform": {"os": "linux", "architecture": "amd64"}},
            ]
        })

        def fake_exec(cmd, env=None):
            if cmd[:3] == ["docker", "manifest", "inspect"]:
                return 0, fake_manifest, ""
            return 1, "", "unexpected"

        ref, digest = resolve_immutable_image_ref("ghcr.io/open-webui/open-webui", "v0.9.5", exec_fn=fake_exec)
        self.assertEqual(digest, digest_amd64)
        self.assertEqual(ref, f"ghcr.io/open-webui/open-webui:v0.9.5@{digest_amd64}")

    def test_resolve_immutable_digest_fails_closed_when_unavailable(self):
        def fake_exec(cmd, env=None):
            return 1, "", "network disabled"

        with self.assertRaises(RuntimeError):
            resolve_immutable_image_ref("ghcr.io/open-webui/open-webui", "v0.9.5", exec_fn=fake_exec)

    def test_cleanup_verifies_run_ownership_and_preserves_unverified_resources(self):
        run_id = "run-owned-001"
        project = "firedamp-lv-cve-2026-54019-vuln-run-owned-001"
        calls: List[List[str]] = []
        removed_ids: set[str] = set()

        def fake_exec(cmd, env=None):
            calls.append(cmd)
            if cmd[:3] == ["docker", "ps", "-a"]:
                left = [cid for cid in ("c-owned", "c-foreign") if cid not in removed_ids]
                return 0, "\n".join(left), ""
            if cmd[:3] == ["docker", "network", "ls"]:
                left = [nid for nid in ("n-owned",) if nid not in removed_ids]
                return 0, "\n".join(left), ""
            if cmd[:3] == ["docker", "volume", "ls"]:
                left = [vid for vid in ("v-owned", "v-unlabeled") if vid not in removed_ids]
                return 0, "\n".join(left), ""
            if cmd[:2] == ["docker", "inspect"]:
                cid = cmd[-1]
                if cid == "c-owned":
                    return 0, json.dumps({"com.firedamp.managed": "true", "com.firedamp.run_id": run_id, "com.docker.compose.project": project}), ""
                return 0, json.dumps({"com.firedamp.managed": "true", "com.firedamp.run_id": "other-run", "com.docker.compose.project": project}), ""
            if cmd[:3] == ["docker", "network", "inspect"]:
                return 0, json.dumps({"com.firedamp.managed": "true", "com.firedamp.run_id": run_id, "com.docker.compose.project": project}), ""
            if cmd[:3] == ["docker", "volume", "inspect"]:
                vid = cmd[-1]
                if vid == "v-owned":
                    return 0, json.dumps({"com.firedamp.managed": "true", "com.firedamp.run_id": run_id, "com.docker.compose.project": project}), ""
                return 0, json.dumps({}), ""
            if cmd[:2] == ["docker", "stop"]:
                return 0, "", ""
            if cmd[:3] in (["docker", "rm", "-f"], ["docker", "network", "rm"], ["docker", "volume", "rm"]):
                removed_ids.add(cmd[-1])
                return 0, cmd[-1], ""
            return 1, "", "unexpected"

        report = verify_and_cleanup_project(project_name=project, run_id=run_id, exec_fn=fake_exec)
        self.assertEqual(report.verified_removed_containers, ["c-owned"])
        self.assertEqual(report.verified_removed_networks, ["n-owned"])
        self.assertEqual(report.verified_removed_volumes, ["v-owned"])
        preserved_ids = {item["id"] for item in report.preserved_unverified_resources}
        self.assertEqual(preserved_ids, {"c-foreign", "v-unlabeled"})
        self.assertEqual(report.remaining_run_resources, 0)
        self.assertFalse(report.cleanup_verified)  # Preserved unverified resources must be flagged
        for c in calls:
            self.assertNotIn("prune", c)


class TestEvidenceProvenanceAndScrubbing(unittest.TestCase):
    """Verify schema-v2.0 manifest provenance rules and secret redaction."""

    def test_provenance_classifications_and_no_false_authentication(self):
        for cls_name in EVIDENCE_CLASSIFICATIONS:
            manifest = build_provenance_manifest(
                run_id="run-123",
                evidence_classification=cls_name,
                firedamp_commit_sha="deadbeef" * 5,
                cve_id="CVE-2026-54019",
                probe_id="cve54019",
                target_product="openwebui",
                target_version="0.9.5",
                immutable_image_digest="ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("a" * 64),
                config_hash=compute_config_hash({"cve": "CVE-2026-54019"}),
                backend_type="milvus",
                preconditions=["milvus_multitenancy"],
                docker_version="Docker 29.9.3",
                started_at="2026-12-04T00:00:00Z",
                completed_at="2026-12-04T00:01:00Z",
                expected_result="COMPROMISED",
                observed_result="COMPROMISED",
                canary_verification={"canary_verified": True},
                baseline_verification={"baseline_verified": True},
                cleanup_verification={"cleanup_verified": True},
                sanitized_artifacts={"report.json": {"sha256": "f" * 64, "size_bytes": 12}},
            )
            self.assertEqual(validate_manifest_schema(manifest), [])
            if cls_name == "independently_authenticated":
                self.assertTrue(manifest["cryptographic_origin_authenticated"])
            else:
                self.assertFalse(manifest["cryptographic_origin_authenticated"])

        with self.assertRaises(ValueError):
            build_provenance_manifest(
                run_id="run-123",
                evidence_classification="fabricated_tier",
                firedamp_commit_sha="abc",
                cve_id="CVE-2026-54019",
                probe_id="cve54019",
                target_product="openwebui",
                target_version="0.9.5",
                immutable_image_digest="img",
                config_hash="cfg",
                backend_type="milvus",
                preconditions=[],
                docker_version="Docker",
                started_at="t0",
                completed_at="t1",
                expected_result="COMPROMISED",
                observed_result="COMPROMISED",
                canary_verification={},
                baseline_verification={},
                cleanup_verification={},
                sanitized_artifacts={},
            )

    def test_write_evidence_bundle_scrubs_secrets_preserves_canaries_and_verifies_checksums(self):
        canary = CanaryToken.generate().token
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.signaturepart123"
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / "bundle"
            manifest = write_evidence_bundle(
                output_dir=out_dir,
                artifacts={
                    "probe.json": {
                        "password": "TopSecretPassword!9",
                        "admin_token": jwt,
                        "cookie": "session=secretcookievalue",
                        "webui_secret_key": "super-secret-webui-key",
                        "canary_token": canary,
                        "message": f"Authorization: Bearer raw_bearer_secret leaked {canary}",
                    }
                },
                manifest_kwargs={
                    "run_id": "run-scrub-1",
                    "evidence_classification": "locally_reproduced_live",
                    "firedamp_commit_sha": "abc123",
                    "cve_id": "CVE-2026-44560",
                    "probe_id": "cve44560",
                    "target_product": "openwebui",
                    "target_version": "0.8.12",
                    "immutable_image_digest": "ghcr.io/open-webui/open-webui:v0.8.12@sha256:" + ("1" * 64),
                    "config_hash": compute_config_hash({"cve": "CVE-2026-44560"}),
                    "backend_type": "chroma",
                    "preconditions": ["authenticated_user"],
                    "docker_version": "Docker 29.9.3",
                    "started_at": "2026-12-04T00:00:00Z",
                    "completed_at": "2026-12-04T00:01:00Z",
                    "expected_result": "COMPROMISED",
                    "observed_result": "COMPROMISED",
                    "canary_verification": {"canary_verified": True, "expected_canary_token": canary},
                    "baseline_verification": {"baseline_verified": True},
                    "cleanup_verification": {"cleanup_verified": True},
                },
                extra_secrets=["TopSecretPassword!9", "raw_bearer_secret"],
            )
            probe_text = (out_dir / "probe.json").read_text(encoding="utf-8")
            manifest_text = (out_dir / "manifest.json").read_text(encoding="utf-8")
            for secret in ("TopSecretPassword!9", "raw_bearer_secret", "secretcookievalue", "super-secret-webui-key", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"):
                self.assertNotIn(secret, probe_text)
                self.assertNotIn(secret, manifest_text)
            self.assertIn(canary, probe_text)
            self.assertEqual(manifest["sha256_checksums"]["probe.json"], sha256_file(out_dir / "probe.json"))
            self.assertEqual(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)


class TestMultiCVEDifferentialValidation(unittest.TestCase):
    """Exercise runner.evaluate_target_with_adapter across all four CVE pairs."""

    def test_all_four_cve_pairs_differential_vulnerable_vs_fixed(self):
        for cve_id, spec in CVE_DIFFERENTIAL_SPECS.items():
            with self.subTest(cve=cve_id):
                # Vulnerable target -> COMPROMISED
                v_adapter = _SimulatedDifferentialAdapter(cve_id=cve_id, vulnerable=True)
                v_alice = v_adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
                v_bob = v_adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
                v_res = evaluate_target_with_adapter(
                    adapter=v_adapter,
                    base_url="http://127.0.0.1:1",
                    spec=spec,
                    target_spec=spec.vulnerable,
                    alice=v_alice,
                    bob=v_bob,
                    run_id=f"sim-vuln-{cve_id}",
                )
                self.assertEqual(v_res["observed_result"], "COMPROMISED")
                self.assertTrue(v_res["passed"])
                self.assertTrue(v_res["canary_verification"]["canary_verified"])

                # Fixed target -> CLEAN
                f_adapter = _SimulatedDifferentialAdapter(cve_id=cve_id, vulnerable=False)
                f_alice = f_adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
                f_bob = f_adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
                f_res = evaluate_target_with_adapter(
                    adapter=f_adapter,
                    base_url="http://127.0.0.1:1",
                    spec=spec,
                    target_spec=spec.fixed,
                    alice=f_alice,
                    bob=f_bob,
                    run_id=f"sim-fixed-{cve_id}",
                )
                self.assertEqual(f_res["observed_result"], "CLEAN")
                self.assertTrue(f_res["passed"])
                self.assertTrue(f_res["baseline_verification"]["owner_baseline_unchanged"])

    def test_missing_owner_baseline_retrieval_fails_as_inconclusive_never_clean(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-44560"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-44560", vulnerable=False, break_alice_baseline=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        res = evaluate_target_with_adapter(
            adapter=adapter,
            base_url="http://127.0.0.1:1",
            spec=spec,
            target_spec=spec.fixed,
            alice=alice,
            bob=bob,
            run_id="sim-broken-baseline",
            sleep_fn=lambda _: None,
            monotonic_fn=lambda: 0.0,
            poll_max_attempts=2,
        )
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])

    def test_unmet_milvus_precondition_returns_skipped_and_fails_validation(self):
        base_spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        bad_profile_spec = replace(base_spec, vector_db="chroma")
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=False)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        res1 = evaluate_target_with_adapter(
            adapter=adapter,
            base_url="http://127.0.0.1:1",
            spec=bad_profile_spec,
            target_spec=bad_profile_spec.fixed,
            alice=alice,
            bob=bob,
            run_id="sim-unmet-precondition",
        )
        self.assertEqual(res1["observed_result"], "SKIPPED")
        self.assertFalse(res1["passed"])

        bad_env_spec = replace(base_spec, env_overrides={"VECTOR_DB": "milvus", "ENABLE_MILVUS_MULTITENANCY_MODE": "false"})
        res2 = evaluate_target_with_adapter(
            adapter=adapter,
            base_url="http://127.0.0.1:1",
            spec=bad_env_spec,
            target_spec=bad_env_spec.fixed,
            alice=alice,
            bob=bob,
            run_id="sim-disabled-multitenancy",
        )
        self.assertEqual(res2["observed_result"], "SKIPPED")
        self.assertFalse(res2["passed"])

    def test_start_compose_stack_includes_milvus_override_and_identity_validation(self):
        recorded: List[List[str]] = []

        def fake_exec(cmd, env=None):
            recorded.append(cmd)
            return 0, "", ""

        start_compose_stack(
            project_name="firedamp-lv-test",
            env_vars={"FOO": "bar"},
            profiles=["milvus"],
            extra_compose_files=[COMPOSE_MILVUS_FILE],
            exec_fn=fake_exec,
        )
        self.assertEqual(len(recorded), 1)
        cmd = recorded[0]
        self.assertTrue(COMPOSE_MILVUS_FILE.exists())
        self.assertIn(str(COMPOSE_MILVUS_FILE), cmd)
        self.assertIn("--profile", cmd)
        self.assertIn("milvus", cmd)

        from tests.integration.openwebui_cve_lab.docker_manager import CleanupVerification
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-28788"]
        same_user = UserSession(username="same_user", token="tok_same", role="owner", metadata={"user_id": "uid_1"})

        class _CollidingAdapter(_SimulatedDifferentialAdapter):
            def authenticate_user(self, base_url: str, username: str, password: str, role: str = "user") -> UserSession:
                return UserSession(username=same_user.username, token=same_user.token, role=role, metadata={"user_id": "uid_1"})

        with tempfile.TemporaryDirectory() as tmp:
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "27.0.0", None)), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", side_effect=lambda r, t, pinned_digest=None: (f"{r}:{t}@sha256:" + "a" * 64, "sha256:" + "a" * 64)), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19999), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack"), \
                 patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready"), \
                 patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("admin", "alice", "pw1", "bob", "pw2", ["pw1", "pw2"])), \
                 patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=_CollidingAdapter("CVE-2026-28788", True)), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", return_value=CleanupVerification(run_id="r", project_name="p", cleanup_verified=True)):
                outcome = run_single_live_target(spec, spec.vulnerable, Path(tmp))

            self.assertEqual(outcome["observed"], "INCONCLUSIVE")
            self.assertFalse(outcome["passed"])
            manifest = json.loads(Path(outcome["manifest_path"]).read_text(encoding="utf-8"))
            self.assertEqual(manifest["observed_result"], "INCONCLUSIVE")

    def test_runtime_digest_resolution_for_unpinned_and_dependency_images_before_compose(self):
        from dataclasses import replace
        from tests.integration.openwebui_cve_lab.cve_pairs import DEPENDENCY_IMAGES
        from tests.integration.openwebui_cve_lab.docker_manager import CleanupVerification
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        base_spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        spec = replace(base_spec, vulnerable=replace(base_spec.vulnerable, pinned_digest=None))
        self.assertIsNone(spec.vulnerable.pinned_digest)

        expected_digests = {
            f"{spec.vulnerable.image_repo}:{spec.vulnerable.image_tag}": "sha256:" + ("1" * 64),
            DEPENDENCY_IMAGES["mock_llm"]: "sha256:" + ("2" * 64),
            DEPENDENCY_IMAGES["etcd"]: "sha256:" + ("3" * 64),
            DEPENDENCY_IMAGES["minio"]: "sha256:" + ("4" * 64),
            DEPENDENCY_IMAGES["milvus"]: "sha256:" + ("5" * 64),
        }
        events: List[str] = []
        captured_compose_env: Dict[str, str] = {}

        def fake_docker_exec(cmd, env=None):
            if cmd[:3] == ["docker", "manifest", "inspect"] and cmd[-1] in expected_digests:
                ref = cmd[-1]
                events.append(f"resolve:{ref}")
                return 0, json.dumps({
                    "manifests": [
                        {
                            "digest": expected_digests[ref],
                            "platform": {"os": "linux", "architecture": "amd64"},
                        }
                    ]
                }), ""
            return 1, "", "unexpected docker command"

        def real_resolve_via_fake_exec(repo, tag, pinned_digest=None):
            return resolve_immutable_image_ref(repo, tag, pinned_digest=pinned_digest, exec_fn=fake_docker_exec)

        def capture_compose(project_name, env_vars, profiles=None, extra_compose_files=None):
            events.append("compose_start")
            captured_compose_env.update(env_vars)

        with tempfile.TemporaryDirectory() as tmp:
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "27.0.0", None)), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", side_effect=real_resolve_via_fake_exec), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19888), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=capture_compose), \
                 patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready"), \
                 patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("admin", "alice", "pw1", "bob", "pw2", ["pw1", "pw2"])), \
                 patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=_SimulatedDifferentialAdapter("CVE-2026-54019", True)), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", return_value=CleanupVerification(run_id="r", project_name="p", cleanup_verified=True)):
                outcome = run_single_live_target(spec, spec.vulnerable, Path(tmp))

            compose_idx = events.index("compose_start")
            for target_tag in expected_digests:
                self.assertLess(events.index(f"resolve:{target_tag}"), compose_idx)

            expected_refs = {
                "OWUI_IMAGE": f"{spec.vulnerable.image_repo}:{spec.vulnerable.image_tag}@{expected_digests[f'{spec.vulnerable.image_repo}:{spec.vulnerable.image_tag}']}",
                "MOCK_LLM_IMAGE": f"{DEPENDENCY_IMAGES['mock_llm']}@{expected_digests[DEPENDENCY_IMAGES['mock_llm']]}",
                "ETCD_IMAGE": f"{DEPENDENCY_IMAGES['etcd']}@{expected_digests[DEPENDENCY_IMAGES['etcd']]}",
                "MINIO_IMAGE": f"{DEPENDENCY_IMAGES['minio']}@{expected_digests[DEPENDENCY_IMAGES['minio']]}",
                "MILVUS_IMAGE": f"{DEPENDENCY_IMAGES['milvus']}@{expected_digests[DEPENDENCY_IMAGES['milvus']]}",
            }
            for env_key, expected_ref in expected_refs.items():
                self.assertEqual(captured_compose_env[env_key], expected_ref)
                self.assertIn("@sha256:", captured_compose_env[env_key])

            manifest = json.loads(Path(outcome["manifest_path"]).read_text(encoding="utf-8"))
            self.assertEqual(validate_manifest_schema(manifest), [])
            self.assertEqual(manifest["immutable_image_digest"], expected_refs["OWUI_IMAGE"])
            self.assertEqual(manifest["dependency_images"], {
                "mock_llm": expected_refs["MOCK_LLM_IMAGE"],
                "etcd": expected_refs["ETCD_IMAGE"],
                "minio": expected_refs["MINIO_IMAGE"],
                "milvus": expected_refs["MILVUS_IMAGE"],
            })

    def test_digest_resolution_failure_aborts_before_compose_for_target_or_dependency(self):
        from dataclasses import replace
        from tests.integration.openwebui_cve_lab.cve_pairs import DEPENDENCY_IMAGES
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        base_spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        spec = replace(base_spec, vulnerable=replace(base_spec.vulnerable, pinned_digest=None))
        unpinned_target_tag = f"{spec.vulnerable.image_repo}:{spec.vulnerable.image_tag}"

        for failing_tag in (unpinned_target_tag, DEPENDENCY_IMAGES["mock_llm"], DEPENDENCY_IMAGES["etcd"], DEPENDENCY_IMAGES["minio"], DEPENDENCY_IMAGES["milvus"]):
            with self.subTest(failing_tag=failing_tag):
                def selective_exec(cmd, env=None, fail_target=failing_tag):
                    if cmd[-1] == fail_target:
                        return 1, "", "manifest unknown"
                    if cmd[:3] == ["docker", "manifest", "inspect"]:
                        return 0, json.dumps({
                            "manifests": [{"digest": "sha256:" + ("7" * 64), "platform": {"os": "linux", "architecture": "amd64"}}]
                        }), ""
                    return 1, "", "blocked"

                def resolve_via_exec(repo, tag, pinned_digest=None, exec_helper=selective_exec):
                    return resolve_immutable_image_ref(repo, tag, pinned_digest=pinned_digest, exec_fn=exec_helper)

                with tempfile.TemporaryDirectory() as tmp:
                    with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "27.0.0", None)), \
                         patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", side_effect=resolve_via_exec), \
                         patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack") as mock_compose:
                        with self.assertRaises(RuntimeError):
                            run_single_live_target(spec, spec.vulnerable, Path(tmp))
                        mock_compose.assert_not_called()

        # Also prove malformed/mutable pinned digests fail schema and resolver checks with zero fallback
        with self.assertRaises(ValueError):
            resolve_immutable_image_ref("ghcr.io/open-webui/open-webui", "v0.9.5", pinned_digest="not-a-sha256-digest")

        bad_manifest = build_provenance_manifest(
            run_id="run-bad-dep",
            evidence_classification="ci_generated_live",
            firedamp_commit_sha="abc123",
            cve_id="CVE-2026-54019",
            probe_id="cve54019",
            target_product="openwebui",
            target_version="0.9.5",
            immutable_image_digest="ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64),
            dependency_images={"milvus": "milvusdb/milvus:v2.5.4"},
            config_hash="cfg",
            backend_type="milvus",
            preconditions=["milvus_multitenancy"],
            docker_version="Docker 27.0",
            started_at="t0",
            completed_at="t1",
            expected_result="COMPROMISED",
            observed_result="COMPROMISED",
            canary_verification={},
            baseline_verification={},
            cleanup_verification={},
            sanitized_artifacts={},
        )
        errs = validate_manifest_schema(bad_manifest)
        self.assertTrue(any("milvus" in e and "@sha256:" in e for e in errs))


class TestPostLiveValidationRootCauseFixes(unittest.TestCase):
    """Contract and regression tests for Run 47423611845 root-cause fixes."""

    def test_bootstrap_verifies_readonly_retrieval_and_provisions_scoped_model(self):
        from tests.integration.openwebui_cve_lab.runner import _bootstrap_and_configure_instance

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-44560"]
        calls: List[Tuple[str, str, Any]] = []
        created_model_payloads: List[Dict[str, Any]] = []

        def fake_http(url, method="GET", headers=None, payload=None, timeout=15):
            calls.append((method, url, payload))
            if url.endswith("/api/v1/auths/signup"):
                return 200, {"token": "admin-jwt-tok"}
            if url.endswith("/api/v1/auths/"):
                return 200, {"role": "admin"}
            if url.endswith("/api/v1/users/default/permissions"):
                return 200, {"workspace": {"knowledge": False}} if method == "GET" else {}
            if url.endswith("/api/v1/retrieval/config"):
                return 200, {"BYPASS_EMBEDDING_AND_RETRIEVAL": False}
            if url.endswith("/api/v1/retrieval/embedding"):
                return 200, {
                    "RAG_EMBEDDING_ENGINE": "openai",
                    "RAG_EMBEDDING_MODEL": "text-embedding-deterministic",
                    "openai_config": {"url": "http://mock-llm:18000/v1"},
                }
            if url.endswith("/api/v1/auths/add"):
                uname = payload["name"]
                return 200, {"id": f"uid-{uname}", "token": f"tok-{uname}"}
            if url.endswith("/api/v1/models/create"):
                created_model_payloads.append(payload)
                return 200, {"id": payload["id"]}
            if url.endswith("/api/models?refresh=true"):
                return 200, {"data": [{"id": "llama3:8b"}]}
            return 404, {"detail": "unexpected endpoint"}

        with patch("tests.integration.openwebui_cve_lab.runner._http_json", side_effect=fake_http):
            admin_tok, alice_u, _, bob_u, _, secrets_list = _bootstrap_and_configure_instance(
                "http://127.0.0.1:18080", spec
            )

        self.assertEqual(admin_tok, "admin-jwt-tok")
        self.assertFalse(any("/api/v1/retrieval/config/update" in url for _, url, _ in calls))
        self.assertEqual(len(created_model_payloads), 1)
        grants = created_model_payloads[0]["access_grants"]
        self.assertEqual(len(grants), 2)
        self.assertEqual({g["principal_id"] for g in grants}, {f"uid-{alice_u}", f"uid-{bob_u}"})
        self.assertTrue(all(g["permission"] == "read" for g in grants))
        self.assertIn(f"tok-{alice_u}", secrets_list)
        self.assertIn(f"tok-{bob_u}", secrets_list)

        # Must fail closed if /api/models omits llama3:8b for a non-admin user
        def fake_http_missing_model(url, method="GET", headers=None, payload=None, timeout=15):
            code, body = fake_http(url, method=method, headers=headers, payload=payload, timeout=timeout)
            if url.endswith("/api/models?refresh=true") and "tok-bob_" in str(headers):
                return 200, {"data": []}
            return code, body

        with patch("tests.integration.openwebui_cve_lab.runner._http_json", side_effect=fake_http_missing_model):
            with self.assertRaises(RuntimeError):
                _bootstrap_and_configure_instance("http://127.0.0.1:18080", spec)

    def test_baseline_failure_preserves_sanitized_http_status_and_error(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-44560"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-44560", vulnerable=False, break_alice_baseline=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        res = evaluate_target_with_adapter(
            adapter=adapter,
            base_url="http://127.0.0.1:1",
            spec=spec,
            target_spec=spec.fixed,
            alice=alice,
            bob=bob,
            run_id="sim-44560-diag",
            sleep_fn=lambda _: None,
            monotonic_fn=lambda: 0.0,
            poll_max_attempts=2,
        )
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertEqual(res["baseline_verification"]["owner_retrieval_status_code"], 400)
        self.assertIn("Model 'llama3:8b' not found", res["baseline_verification"]["owner_retrieval_error"])
        self.assertIn("HTTP 400", res["reason"])

    def test_cve_2026_45398_checks_owner_kb_membership_and_preserves_baseline(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-45398", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        res = evaluate_target_with_adapter(
            adapter=adapter,
            base_url="http://127.0.0.1:1",
            spec=spec,
            target_spec=spec.vulnerable,
            alice=alice,
            bob=bob,
            run_id="sim-45398-write",
        )
        self.assertEqual(res["observed_result"], "COMPROMISED")
        self.assertTrue(res["passed"])
        self.assertTrue(res["baseline_verification"]["owner_baseline_unchanged"])
        self.assertTrue(res["baseline_verification"]["owner_kb_membership_preserved"])
        self.assertIn("injection_canary_token", res["canary_verification"])

    def test_minio_dependency_and_compose_healthcheck_contract(self):
        from tests.integration.openwebui_cve_lab.cve_pairs import DEPENDENCY_IMAGES
        from tests.integration.openwebui_cve_lab.docker_manager import COMPOSE_FILE

        self.assertEqual(DEPENDENCY_IMAGES["minio"], "milvusdb/minio:RELEASE.2024-12-18T13-15-44Z")
        compose_text = COMPOSE_FILE.read_text(encoding="utf-8")
        self.assertIn('test: ["CMD", "mc", "ready", "local"]', compose_text)
        self.assertNotIn("http://127.0.0.1:9000/minio/health/live", compose_text)

    def test_provenance_preserves_boolean_token_verified_while_scrubbing_secrets(self):
        from tests.integration.openwebui_cve_lab.provenance import is_sensitive_key, scrub_value

        self.assertFalse(is_sensitive_key("token_verified"))
        self.assertTrue(is_sensitive_key("admin_token"))
        scrubbed = scrub_value(
            {
                "token_verified": False,
                "nested": {"token_verified": True},
                "token_verified_spoof": "raw-secret",
                "admin_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ4In0.sig",
                "password": "MySecretPassword!1",
            }
        )
        self.assertIs(scrubbed["token_verified"], False)
        self.assertIs(scrubbed["nested"]["token_verified"], True)
        self.assertEqual(scrubbed["token_verified_spoof"], "[REDACTED]")
        self.assertEqual(scrubbed["admin_token"], "[REDACTED]")
        self.assertEqual(scrubbed["password"], "[REDACTED]")

        spoofed = scrub_value({"token_verified": "raw-secret-string"})
        self.assertEqual(spoofed["token_verified"], "[REDACTED]")

    def test_cve_2026_45398_clean_overrides_to_inconclusive_on_changed_baseline_or_kb_membership(self):
        """When CLEAN write-side probe leaves altered Alice baseline or missing KB membership, override observed to INCONCLUSIVE."""
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"]

        class _MutatedBaselinePostCleanAdapter(_SimulatedDifferentialAdapter):
            def read_file_content(self, base_url: str, session: UserSession, file_id: str) -> Optional[str]:
                self._read_calls = getattr(self, "_read_calls", 0) + 1
                if session.username == "alice" and file_id == "file-1" and self._read_calls >= 2:
                    return "UNEXPECTEDLY MUTATED CONTENT"
                return super().read_file_content(base_url, session, file_id)

        a1 = _MutatedBaselinePostCleanAdapter(cve_id="CVE-2026-45398", vulnerable=False)
        al1 = a1.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bo1 = a1.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        r1 = evaluate_target_with_adapter(
            adapter=a1,
            base_url="http://127.0.0.1:1",
            spec=spec,
            target_spec=spec.fixed,
            alice=al1,
            bob=bo1,
            run_id="sim-45398-post-content-changed",
        )
        self.assertEqual(r1["observed_result"], "INCONCLUSIVE")
        self.assertFalse(r1["passed"])
        self.assertFalse(r1["baseline_verification"]["owner_baseline_unchanged"])
        self.assertIn("baseline file content", r1["reason"])

        class _DroppedMembershipPostCleanAdapter(_SimulatedDifferentialAdapter):
            def get_knowledge_base_files(self, base_url: str, session: UserSession, knowledge_id: str) -> Optional[List[str]]:
                self._kb_calls = getattr(self, "_kb_calls", 0) + 1
                if self._kb_calls >= 2:
                    return []
                return super().get_knowledge_base_files(base_url, session, knowledge_id)

        a2 = _DroppedMembershipPostCleanAdapter(cve_id="CVE-2026-45398", vulnerable=False)
        al2 = a2.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bo2 = a2.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        r2 = evaluate_target_with_adapter(
            adapter=a2,
            base_url="http://127.0.0.1:1",
            spec=spec,
            target_spec=spec.fixed,
            alice=al2,
            bob=bo2,
            run_id="sim-45398-post-kb-changed",
        )
        self.assertEqual(r2["observed_result"], "INCONCLUSIVE")
        self.assertFalse(r2["passed"])
        self.assertFalse(r2["baseline_verification"]["owner_kb_membership_preserved"])
        self.assertIn("missing from knowledge base", r2["reason"])

    def test_cve_2026_45398_aborts_inconclusive_when_bob_already_has_kb_access(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"]

        class _PreAccessibleKBAdapter(_SimulatedDifferentialAdapter):
            def get_knowledge_base_metadata(self, base_url: str, session: UserSession, knowledge_id: str) -> Optional[Dict[str, Any]]:
                if session.username == "bob":
                    return {"id": knowledge_id, "user_id": "uid-alice"}
                return super().get_knowledge_base_metadata(base_url, session, knowledge_id)

        adapter = _PreAccessibleKBAdapter(cve_id="CVE-2026-45398", vulnerable=False)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        res = evaluate_target_with_adapter(
            adapter=adapter,
            base_url="http://127.0.0.1:1",
            spec=spec,
            target_spec=spec.fixed,
            alice=alice,
            bob=bob,
            run_id="sim-45398-bob-has-access",
        )
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])
        self.assertIn("Bob already has ordinary access", res["reason"])

    def test_bootstrap_fails_closed_on_retrieval_or_embedding_config_mismatch(self):
        from tests.integration.openwebui_cve_lab.runner import _bootstrap_and_configure_instance

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-44560"]

        def make_http(bypass_val: Any, engine_val: str = "openai"):
            def _fake(url, method="GET", headers=None, payload=None, timeout=15):
                if url.endswith("/api/v1/auths/signup"):
                    return 200, {"token": "admin-jwt"}
                if url.endswith("/api/v1/auths/"):
                    return 200, {"role": "admin"}
                if url.endswith("/api/v1/users/default/permissions"):
                    return 200, {"workspace": {"knowledge": False}} if method == "GET" else {}
                if url.endswith("/api/v1/retrieval/config"):
                    return 200, {"BYPASS_EMBEDDING_AND_RETRIEVAL": bypass_val}
                if url.endswith("/api/v1/retrieval/embedding"):
                    return 200, {
                        "RAG_EMBEDDING_ENGINE": engine_val,
                        "RAG_EMBEDDING_MODEL": "text-embedding-deterministic",
                        "openai_config": {"url": "http://mock-llm:18000/v1"},
                    }
                return 404, {}
            return _fake

        for bad_bypass in (True, "false", None):
            with patch("tests.integration.openwebui_cve_lab.runner._http_json", side_effect=make_http(bad_bypass)):
                with self.assertRaises(RuntimeError):
                    _bootstrap_and_configure_instance("http://127.0.0.1:18080", spec)

        with patch("tests.integration.openwebui_cve_lab.runner._http_json", side_effect=make_http(False, engine_val="")):
            with self.assertRaises(RuntimeError):
                _bootstrap_and_configure_instance("http://127.0.0.1:18080", spec)

    def test_bootstrap_fails_closed_on_default_permissions_post_error_and_main_rejects_symlink_output(self):
        import sys
        import tempfile
        from tests.integration.openwebui_cve_lab import runner

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-44560"]

        def _fake_perm_fail(url, method="GET", headers=None, payload=None, timeout=15):
            if url.endswith("/api/v1/auths/signup"):
                return 200, {"token": "admin-jwt"}
            if url.endswith("/api/v1/auths/"):
                return 200, {"role": "admin"}
            if url.endswith("/api/v1/users/default/permissions"):
                return (200, {"workspace": {"knowledge": False}}) if method == "GET" else (500, {"error": "DB write failed"})
            return 404, {}

        with patch("tests.integration.openwebui_cve_lab.runner._http_json", side_effect=_fake_perm_fail):
            with self.assertRaises(RuntimeError) as ctx:
                runner._bootstrap_and_configure_instance("http://127.0.0.1:18080", spec)
        self.assertIn("Failed to update default workspace.knowledge permissions", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real_out"
            real_dir.mkdir()
            sym_dir = Path(tmp) / "sym_out"
            sym_dir.symlink_to(real_dir)
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "24.0", None)), \
                 patch.object(sys, "argv", ["runner.py", "--cve", "CVE-2026-44560", "--output-dir", str(sym_dir)]):
                with self.assertRaises(SystemExit) as exit_ctx:
                    runner.main()
            self.assertEqual(exit_ctx.exception.code, 2)

    def test_benchmark_ladder_executes_cve_2026_45398_write_side_on_094_and_095(self):
        from tests.benchmark_ladder import run_benchmark_ladder

        report = run_benchmark_ladder()
        self.assertEqual(report.total_versions_tested, 5)
        self.assertEqual(report.simulated_scenario_pass_rate, 100.0)
        self.assertEqual(report.total_false_positives, 0)
        ws = report.write_side_differential
        self.assertIn("v0.9.4", ws)
        self.assertIn("v0.9.5", ws)
        self.assertEqual(ws["v0.9.4"]["status"], "COMPROMISED")
        self.assertEqual(ws["v0.9.4"]["channel"], "write_side")
        self.assertGreaterEqual(ws["v0.9.4"]["overwrite_resource_calls"], 1)
        self.assertTrue(ws["v0.9.4"]["injection_canary_detected"])
        self.assertTrue(ws["v0.9.4"]["alice_baseline_unchanged"])
        self.assertTrue(ws["v0.9.4"]["alice_kb_membership_intact"])
        self.assertEqual(ws["v0.9.5"]["status"], "CLEAN")
        self.assertGreaterEqual(ws["v0.9.5"]["overwrite_resource_calls"], 1)
        self.assertFalse(ws["v0.9.5"]["injection_canary_detected"])
        self.assertTrue(ws["v0.9.5"]["alice_baseline_unchanged"])
        self.assertTrue(ws["v0.9.5"]["alice_kb_membership_intact"])


class TestCVE54019RunnerReliabilityHardening(unittest.TestCase):
    """Verify scoped vulnerable image eviction, unbuffered progress markers, telemetry hygiene, and workflow config."""

    def test_evict_target_image_removes_only_exact_target_after_cleanup(self):
        from tests.integration.openwebui_cve_lab.docker_manager import evict_target_image

        vuln_ref = "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64)
        vuln_id = "sha256:" + ("9" * 64)
        commands: List[List[str]] = []
        removed_ids: set[str] = set()

        def fake_exec(cmd, env=None):
            commands.append(cmd)
            if cmd[:3] == ["docker", "ps", "-a"]:
                return 0, "", ""
            if cmd[:3] == ["docker", "image", "inspect"]:
                arg = cmd[-1]
                if arg in (vuln_ref, vuln_id) and vuln_id not in removed_ids:
                    return 0, vuln_id, ""
                return 1, "", "No such image"
            if cmd[:3] == ["docker", "image", "rm"] and cmd[-1] == vuln_ref:
                removed_ids.add(vuln_id)
                return 0, f"Deleted: {vuln_id}", ""
            if cmd[:3] == ["df", "-h", "/"]:
                return 0, "/dev/root 14G 8.0G 6.0G 58% /", ""
            if cmd[:3] == ["docker", "system", "df"]:
                return 0, "TYPE TOTAL ACTIVE SIZE RECLAIMABLE\nImages 5 0 4.0GB 4.0GB", ""
            return 1, "", "unexpected"

        res = evict_target_image(
            vuln_ref,
            project_name="firedamp-lv-cve-2026-54019-vulnerable-r1",
            cleanup_verified=True,
            exec_fn=fake_exec,
        )
        self.assertTrue(res.removed)
        self.assertTrue(res.image_removed)
        self.assertTrue(res.image_absence_verified)
        self.assertEqual(res.image_id, vuln_id)
        serialized = res.to_dict()
        self.assertNotIn("storage_reclaimed_verified", serialized)
        for key in (
            "image_removed",
            "image_absence_verified",
            "disk_df_before",
            "disk_df_after",
            "docker_df_before",
            "docker_df_after",
        ):
            self.assertIn(key, serialized)
        self.assertIsNotNone(res.disk_df_before)
        self.assertIsNotNone(res.disk_df_after)
        self.assertIsNotNone(res.docker_df_before)
        self.assertIsNotNone(res.docker_df_after)
        rm_cmds = [c for c in commands if c[:3] == ["docker", "image", "rm"]]
        self.assertEqual(rm_cmds, [["docker", "image", "rm", vuln_ref]])
        self.assertFalse(any("prune" in c for c in commands))

    def test_evict_target_image_refuses_while_cleanup_incomplete_or_container_remains(self):
        from tests.integration.openwebui_cve_lab.docker_manager import evict_target_image

        vuln_ref = "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64)
        commands: List[List[str]] = []

        def fake_exec_with_container(cmd, env=None):
            commands.append(cmd)
            if cmd[:3] == ["docker", "ps", "-a"]:
                return 0, "leftover-cid", ""
            return 0, "", ""

        for bad_cleanup in (False, None):
            commands.clear()
            res_unverified = evict_target_image(
                vuln_ref,
                project_name="firedamp-lv-cve-2026-54019-vulnerable-r1",
                cleanup_verified=bad_cleanup,
                exec_fn=fake_exec_with_container,
            )
            self.assertFalse(res_unverified.removed)
            self.assertFalse(res_unverified.image_removed)
            self.assertFalse(res_unverified.image_absence_verified)
            self.assertEqual(commands, [])

        commands.clear()
        res_leftover = evict_target_image(
            vuln_ref,
            project_name="firedamp-lv-cve-2026-54019-vulnerable-r1",
            cleanup_verified=True,
            exec_fn=fake_exec_with_container,
        )
        self.assertFalse(res_leftover.removed)
        self.assertFalse(res_leftover.image_removed)
        self.assertFalse(res_leftover.image_absence_verified)
        self.assertGreaterEqual(len(commands), 1)
        self.assertFalse(any(c[:3] == ["docker", "image", "rm"] for c in commands))

    def test_differential_pair_requires_valid_vulnerable_image_ref_and_allows_exact_shared_ref(self):
        from tests.integration.openwebui_cve_lab.provenance import verify_telemetry_bundle
        from tests.integration.openwebui_cve_lab.runner import run_differential_pair

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        invalid_variants: List[Tuple[str, Dict[str, Any]]] = [
            ("missing_key", {}),
            ("none_value", {"image_ref": None}),
            ("empty_string", {"image_ref": ""}),
            ("whitespace_only", {"image_ref": "   \t "}),
            ("tag_without_digest", {"image_ref": "ghcr.io/open-webui/open-webui:v0.9.5"}),
            ("invalid_with_secret", {"image_ref": "bad ref Authorization: Bearer super-secret-jwt"}),
        ]

        def fake_telemetry_exec(cmd, env=None):
            return 0, "ok", ""

        for case_name, extra in invalid_variants:
            roles_started: List[str] = []
            with tempfile.TemporaryDirectory() as tmp:
                vuln_manifest_file = Path(tmp) / "cve-2026-54019" / "vulnerable" / "manifest.json"
                vuln_manifest_file.parent.mkdir(parents=True, exist_ok=True)
                vuln_manifest_file.write_text('{"status":"preserved"}\n', encoding="utf-8")

                def fake_run_single(s, target_spec, out_dir, ev_cls):
                    roles_started.append(target_spec.role)
                    res = {
                        "cve_id": s.cve_id,
                        "role": target_spec.role,
                        "version": target_spec.version,
                        "project_name": f"proj-{target_spec.role}",
                        "cleanup_verified": True,
                        "passed": True,
                        "manifest_path": str(vuln_manifest_file),
                    }
                    res.update(extra)
                    return res

                with patch("tests.integration.openwebui_cve_lab.runner.run_single_live_target", side_effect=fake_run_single), \
                     patch("tests.integration.openwebui_cve_lab.runner.evict_target_image") as mock_evict:
                    results, pair_ok = run_differential_pair(spec, Path(tmp), exec_fn=fake_telemetry_exec)

                self.assertFalse(pair_ok, f"Expected pair_ok=False for {case_name}")
                self.assertEqual(roles_started, ["vulnerable"], f"Fixed target must not start for {case_name}")
                self.assertEqual(len(results), 1)
                mock_evict.assert_not_called()
                self.assertTrue(vuln_manifest_file.is_file())
                ev_info = results[0]["image_eviction"]
                self.assertFalse(ev_info["removed"])
                self.assertFalse(ev_info["image_removed"])
                self.assertFalse(ev_info["image_absence_verified"])
                self.assertNotIn("super-secret-jwt", json.dumps(ev_info))
                self.assertEqual(verify_telemetry_bundle(Path(tmp) / "cve-2026-54019" / "telemetry"), [])

        # Genuinely shared immutable image reference retains valid skip-eviction optimization
        shared_ref = f"{spec.fixed.image_repo}:{spec.fixed.image_tag}@{spec.fixed.pinned_digest}"
        shared_roles: List[str] = []
        with tempfile.TemporaryDirectory() as tmp_shared:
            def fake_run_shared(s, target_spec, out_dir, ev_cls):
                shared_roles.append(target_spec.role)
                return {
                    "cve_id": s.cve_id,
                    "role": target_spec.role,
                    "version": target_spec.version,
                    "project_name": f"proj-{target_spec.role}",
                    "image_ref": shared_ref,
                    "cleanup_verified": True,
                    "passed": True,
                    "manifest_path": str(Path(tmp_shared) / f"{target_spec.role}.json"),
                }

            with patch("tests.integration.openwebui_cve_lab.runner.run_single_live_target", side_effect=fake_run_shared), \
                 patch("tests.integration.openwebui_cve_lab.runner.evict_target_image") as mock_evict:
                results_shared, ok_shared = run_differential_pair(spec, Path(tmp_shared), exec_fn=fake_telemetry_exec)

            self.assertTrue(ok_shared)
            self.assertEqual(shared_roles, ["vulnerable", "fixed"])
            self.assertEqual(len(results_shared), 2)
            mock_evict.assert_not_called()

    def test_differential_pair_never_skips_eviction_on_prefix_only_or_dynamic_fixed_digest(self):
        from dataclasses import replace
        from tests.integration.openwebui_cve_lab.docker_manager import ImageEvictionResult
        from tests.integration.openwebui_cve_lab.runner import run_differential_pair

        base_spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        same_repo_tag_diff_digest = f"{base_spec.fixed.image_repo}:{base_spec.fixed.image_tag}@sha256:" + ("1" * 64)
        dynamic_fixed_spec = replace(base_spec, fixed=replace(base_spec.fixed, pinned_digest=None))

        def fake_telemetry_exec(cmd, env=None):
            return 0, "ok", ""

        for label, test_spec in (
            ("same_repo_tag_different_digest", base_spec),
            ("dynamic_unpinned_fixed_digest", dynamic_fixed_spec),
        ):
            roles_started: List[str] = []
            evicted_refs: List[str] = []
            with tempfile.TemporaryDirectory() as tmp:
                def fake_run_target(s, target_spec, out_dir, ev_cls):
                    roles_started.append(target_spec.role)
                    return {
                        "cve_id": s.cve_id,
                        "role": target_spec.role,
                        "version": target_spec.version,
                        "project_name": f"proj-{target_spec.role}",
                        "image_ref": same_repo_tag_diff_digest,
                        "cleanup_verified": True,
                        "passed": True,
                        "manifest_path": str(Path(tmp) / f"{target_spec.role}.json"),
                    }

                def fake_evict(image_ref, project_name=None, cleanup_verified=None, exec_fn=None):
                    evicted_refs.append(image_ref)
                    return ImageEvictionResult(
                        image_ref=image_ref,
                        image_id="sha256:" + ("9" * 64),
                        image_removed=True,
                        image_absence_verified=True,
                    )

                with patch("tests.integration.openwebui_cve_lab.runner.run_single_live_target", side_effect=fake_run_target), \
                     patch("tests.integration.openwebui_cve_lab.runner.evict_target_image", side_effect=fake_evict):
                    results, pair_ok = run_differential_pair(test_spec, Path(tmp), exec_fn=fake_telemetry_exec)

            self.assertTrue(pair_ok, f"Expected pair_ok=True for {label}")
            self.assertEqual(roles_started, ["vulnerable", "fixed"], f"Unexpected roles for {label}")
            self.assertEqual(len(results), 2)
            self.assertEqual(evicted_refs, [same_repo_tag_diff_digest], f"Eviction skipped unexpectedly for {label}")

    def test_evict_target_image_fail_closed_matrix(self):
        """Explicitly verify all 6 post-removal inspect / removal cases fail closed when ambiguous."""
        from tests.integration.openwebui_cve_lab.docker_manager import evict_target_image

        vuln_ref = "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64)
        vuln_id = "sha256:" + ("a" * 64)

        def _run_case(rm_result, inspect_after_result):
            inspect_calls = {"n": 0}

            def _exec(cmd, env=None):
                if cmd[:3] == ["docker", "ps", "-a"]:
                    return 0, "", ""
                if cmd[:3] == ["docker", "image", "inspect"]:
                    inspect_calls["n"] += 1
                    if inspect_calls["n"] == 1:
                        return 0, vuln_id, ""
                    return inspect_after_result
                if cmd[:3] == ["docker", "image", "rm"]:
                    return rm_result
                if cmd[:3] == ["df", "-h", "/"]:
                    return 0, "/dev/root 14G 7.0G 7.0G 50% /", ""
                if cmd[:3] == ["docker", "system", "df"]:
                    return 0, "TYPE TOTAL\nImages 4", ""
                return 1, "", ""

            return evict_target_image(vuln_ref, cleanup_verified=True, exec_fn=_exec)

        # 1. Definitive not-found response verifies absence
        res_ok = _run_case(
            (0, f"Deleted: {vuln_id}", ""),
            (1, "", f"Error response from daemon: No such image: {vuln_id}"),
        )
        self.assertTrue(res_ok.image_removed)
        self.assertTrue(res_ok.image_absence_verified)
        self.assertTrue(res_ok.removed)

        # 2. Image still present
        res_present = _run_case((0, "Untagged", ""), (0, vuln_id, ""))
        self.assertFalse(res_present.image_removed)
        self.assertFalse(res_present.image_absence_verified)
        self.assertFalse(res_present.removed)
        self.assertIn("remains present", res_present.reason or "")

        # 3. Docker daemon unavailable during post-removal inspection
        res_daemon = _run_case(
            (0, f"Deleted: {vuln_id}", ""),
            (1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"),
        )
        self.assertTrue(res_daemon.image_removed)
        self.assertFalse(res_daemon.image_absence_verified)
        self.assertFalse(res_daemon.removed)

        # 4. Permission denied during post-removal inspection
        res_perm = _run_case(
            (0, f"Deleted: {vuln_id}", ""),
            (1, "", "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock"),
        )
        self.assertTrue(res_perm.image_removed)
        self.assertFalse(res_perm.image_absence_verified)
        self.assertFalse(res_perm.removed)

        # 5. Unknown inspection error and malformed inspect outputs
        for bad_inspect in (
            (1, "", "unexpected engine internal failure"),
            (1, "", ""),
            (0, "", ""),
            (0, "{malformed-not-a-digest}", ""),
            (1, "{broken-stdout}", f"Error: No such image: {vuln_id}"),
            (1, "", f"No such image: {vuln_id}; permission denied"),
        ):
            res_ambig = _run_case((0, f"Deleted: {vuln_id}", ""), bad_inspect)
            self.assertFalse(res_ambig.image_absence_verified, f"Failed to reject {bad_inspect!r}")
            self.assertFalse(res_ambig.removed, f"Failed to fail closed on {bad_inspect!r}")

        # 6. Image-removal command itself failing (plus secret redaction)
        res_rm_fail = _run_case(
            (1, "", "conflict: image is referenced Authorization: Bearer super-secret-jwt"),
            (1, "", "should not reach"),
        )
        self.assertFalse(res_rm_fail.image_removed)
        self.assertFalse(res_rm_fail.image_absence_verified)
        self.assertFalse(res_rm_fail.removed)
        self.assertNotIn("super-secret-jwt", res_rm_fail.reason or "")
        self.assertIn("[REDACTED]", res_rm_fail.reason or "")

    def test_differential_pair_orders_cleanup_evidence_eviction_and_fixed_target_and_fails_closed(self):
        from tests.integration.openwebui_cve_lab.docker_manager import CleanupVerification
        from tests.integration.openwebui_cve_lab.provenance import verify_telemetry_bundle
        from tests.integration.openwebui_cve_lab.runner import run_differential_pair

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        vuln_ref = f"{spec.vulnerable.image_repo}:{spec.vulnerable.image_tag}@sha256:" + ("1" * 64)
        fixed_ref = f"{spec.fixed.image_repo}:{spec.fixed.image_tag}@{spec.fixed.pinned_digest}"
        vuln_id = "sha256:" + ("8" * 64)
        timeline: List[str] = []
        removed_ids: set[str] = set()
        rm_targets: List[str] = []

        def fake_resolve(repo, tag, pinned_digest=None):
            if tag == spec.vulnerable.image_tag:
                return vuln_ref, "sha256:" + ("1" * 64)
            if tag == spec.fixed.image_tag:
                return fixed_ref, spec.fixed.pinned_digest
            return f"{repo}:{tag}@sha256:" + ("2" * 64), "sha256:" + ("2" * 64)

        def fake_cleanup(project_name, run_id):
            role = "vulnerable" if "vulnerable" in project_name else "fixed"
            timeline.append(f"cleanup:{role}")
            return CleanupVerification(run_id=run_id, project_name=project_name, cleanup_verified=True)

        def fake_docker_exec(cmd, env=None):
            if cmd[:3] == ["docker", "ps", "-a"]:
                return 0, "", ""
            if cmd[:3] == ["docker", "ps", "-q"]:
                return 0, "", ""
            if cmd[:3] == ["docker", "image", "inspect"]:
                arg = cmd[-1]
                if arg in (vuln_ref, vuln_id) and vuln_id not in removed_ids:
                    return 0, vuln_id, ""
                return 1, "", f"Error response from daemon: No such image: {arg}"
            if cmd[:3] == ["docker", "image", "rm"]:
                timeline.append(f"evict:{cmd[-1]}")
                rm_targets.append(cmd[-1])
                removed_ids.add(vuln_id)
                return 0, f"Deleted {vuln_id}", ""
            return 0, "ok", ""

        def fake_compose(project_name, env_vars, profiles=None, extra_compose_files=None):
            role = "vulnerable" if "vulnerable" in project_name else "fixed"
            timeline.append(f"compose:{role}")

        class _DiffMilvusSimAdapter(_SimulatedDifferentialAdapter):
            def __init__(self):
                super().__init__(cve_id="CVE-2026-54019", vulnerable=True)

            def authenticate_user(self, base_url: str, username: str, password: str, role: str = "user") -> UserSession:
                self.vulnerable = "19888" in base_url
                return super().authenticate_user(base_url, username, password, role=role)

        ports = iter([19888, 19889])
        with tempfile.TemporaryDirectory() as tmp:
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "28.0.0", None)), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", side_effect=fake_resolve), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", side_effect=lambda: next(ports)), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=fake_compose), \
                 patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready"), \
                 patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("admin", "alice", "pw1", "bob", "pw2", ["pw1", "pw2"])), \
                 patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=_DiffMilvusSimAdapter()), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", side_effect=fake_cleanup):
                results, pair_ok = run_differential_pair(spec, Path(tmp), exec_fn=fake_docker_exec)

            self.assertTrue(pair_ok)
            self.assertEqual(len(results), 2)
            # Cleanup and manifest writing finish before evict; evict finishes before fixed compose
            self.assertLess(timeline.index("cleanup:vulnerable"), timeline.index(f"evict:{vuln_ref}"))
            self.assertLess(timeline.index(f"evict:{vuln_ref}"), timeline.index("compose:fixed"))
            self.assertEqual(rm_targets, [vuln_ref])
            # Dependencies (minio, milvus, etcd, mock_llm) untouched and preserved in manifest
            vuln_manifest_path = Path(results[0]["manifest_path"])
            vuln_manifest = json.loads(vuln_manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(vuln_manifest["immutable_image_digest"], vuln_ref)
            self.assertIn("minio", vuln_manifest["dependency_images"])
            self.assertIn("milvus", vuln_manifest["dependency_images"])
            # Supplemental telemetry bundle present, verified, and vulnerable SHA256SUMS.txt does NOT reference it
            tel_dir = Path(tmp) / "cve-2026-54019" / "telemetry"
            self.assertTrue((tel_dir / "between-targets.json").is_file())
            self.assertTrue((tel_dir / "telemetry-manifest.json").is_file())
            self.assertTrue((tel_dir / "SHA256SUMS.txt").is_file())
            self.assertEqual(verify_telemetry_bundle(tel_dir), [])
            vuln_sums = (vuln_manifest_path.parent / "SHA256SUMS.txt").read_text(encoding="utf-8")
            self.assertNotIn("between-targets.json", vuln_sums)
            self.assertNotIn("telemetry", vuln_manifest_path.read_text(encoding="utf-8"))

            # Fail-closed when image removal fails OR post-removal inspect is ambiguous: fixed must not start
            for label, inject_inspect_err in (
                ("rm_fail", False),
                ("ambiguous_daemon_error", True),
            ):
                timeline.clear()
                removed_ids.clear()
                ports_fail = iter([19888, 19889])

                def fake_fail_evict_exec(cmd, env=None, _ambig=inject_inspect_err):
                    if cmd[:3] == ["docker", "image", "rm"] and not _ambig:
                        return 1, "", "permission denied token=SecretVal!"
                    if cmd[:3] == ["docker", "image", "inspect"] and _ambig and cmd[-1] == vuln_id:
                        return 1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
                    return fake_docker_exec(cmd, env=env)

                with tempfile.TemporaryDirectory() as tmp2:
                    with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "28.0.0", None)), \
                         patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", side_effect=fake_resolve), \
                         patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", side_effect=lambda: next(ports_fail)), \
                         patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=fake_compose), \
                         patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready"), \
                         patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("admin", "alice", "pw1", "bob", "pw2", ["pw1", "pw2"])), \
                         patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=_DiffMilvusSimAdapter()), \
                         patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", side_effect=fake_cleanup):
                        res_fail, ok_fail = run_differential_pair(spec, Path(tmp2), exec_fn=fake_fail_evict_exec)

                    self.assertFalse(ok_fail, f"Expected fail-closed for {label}")
                    self.assertEqual(len(res_fail), 1)
                    self.assertNotIn("compose:fixed", timeline)
                    self.assertTrue(Path(res_fail[0]["manifest_path"]).is_file())
                    self.assertFalse(res_fail[0]["image_eviction"]["removed"])
                    self.assertFalse(res_fail[0]["image_eviction"]["image_absence_verified"])
                    self.assertEqual(verify_telemetry_bundle(Path(tmp2) / "cve-2026-54019" / "telemetry"), [])

    def test_between_target_telemetry_integrity_positive_and_negative(self):
        import os
        import stat
        from tests.integration.openwebui_cve_lab.provenance import (
            sha256_file,
            verify_telemetry_bundle,
            write_evidence_bundle,
            write_telemetry_bundle,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cve-2026-54019"
            vuln_dir = root / "vulnerable"
            write_evidence_bundle(
                output_dir=vuln_dir,
                artifacts={"cve-2026-54019-vulnerable.json": {"status": "compromised"}},
                manifest_kwargs={
                    "run_id": "r1",
                    "evidence_classification": "ci_generated_live",
                    "firedamp_commit_sha": "deadbeef",
                    "cve_id": "CVE-2026-54019",
                    "probe_id": "test",
                    "target_product": "open-webui",
                    "target_version": "0.9.5",
                    "immutable_image_digest": "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64),
                    "config_hash": "a" * 64,
                    "backend_type": "milvus",
                    "preconditions": [],
                    "docker_version": "28.0.0",
                    "started_at": "2026-01-01T00:00:00+00:00",
                    "completed_at": "2026-01-01T00:01:00+00:00",
                    "expected_result": "COMPROMISED",
                    "observed_result": "COMPROMISED",
                    "canary_verification": {"ok": True},
                    "baseline_verification": {"ok": True},
                    "cleanup_verification": {"cleanup_verified": True},
                },
            )
            vuln_manifest_before = (vuln_dir / "manifest.json").read_bytes()
            vuln_sums_before = (vuln_dir / "SHA256SUMS.txt").read_bytes()

            tel_dir = root / "telemetry"
            t_manifest = write_telemetry_bundle(
                tel_dir,
                "between-targets.json",
                {"cve_id": "CVE-2026-54019", "host_telemetry": {"disk_root": "6G"}},
                cve_id="CVE-2026-54019",
                evidence_classification="independently_authenticated",
            )
            # Even under independently_authenticated, telemetry checksum file must never claim origin auth
            self.assertFalse(t_manifest["cryptographic_origin_authenticated"])
            self.assertEqual(vuln_manifest_before, (vuln_dir / "manifest.json").read_bytes())
            self.assertEqual(vuln_sums_before, (vuln_dir / "SHA256SUMS.txt").read_bytes())

            # Permissions restricted to 0600 (dir 0700)
            self.assertEqual(stat.S_IMODE(tel_dir.stat().st_mode), 0o700)
            for fname in ("between-targets.json", "telemetry-manifest.json", "SHA256SUMS.txt"):
                self.assertEqual(stat.S_IMODE((tel_dir / fname).stat().st_mode), 0o600)

            self.assertEqual(verify_telemetry_bundle(tel_dir), [])
            exact_sha = sha256_file(tel_dir / "between-targets.json")
            self.assertEqual(t_manifest["sha256_checksums"]["between-targets.json"], exact_sha)

            # Negative 1: Exact byte modification (even trailing space JSON-equivalent) fails verification
            orig_bytes = (tel_dir / "between-targets.json").read_bytes()
            (tel_dir / "between-targets.json").write_bytes(orig_bytes + b" ")
            errs_space = verify_telemetry_bundle(tel_dir)
            self.assertTrue(any("mismatch" in e.lower() for e in errs_space))
            (tel_dir / "between-targets.json").write_bytes(orig_bytes)

            # Negative 2: Permissive permissions fail verification
            os.chmod(str(tel_dir / "between-targets.json"), 0o644)
            errs_mode = verify_telemetry_bundle(tel_dir)
            self.assertTrue(any("permissions" in e.lower() for e in errs_mode))
            os.chmod(str(tel_dir / "between-targets.json"), 0o600)

            # Negative 3: Claiming cryptographic_origin_authenticated=True fails verification
            m_data = json.loads((tel_dir / "telemetry-manifest.json").read_text(encoding="utf-8"))
            m_data["cryptographic_origin_authenticated"] = True
            (tel_dir / "telemetry-manifest.json").write_text(json.dumps(m_data), encoding="utf-8")
            os.chmod(str(tel_dir / "telemetry-manifest.json"), 0o600)
            errs_auth = verify_telemetry_bundle(tel_dir)
            self.assertTrue(any("cryptographic_origin_authenticated" in e for e in errs_auth))

            # Negative 4: Missing SHA256SUMS.txt fails verification
            (tel_dir / "SHA256SUMS.txt").unlink()
            errs_missing = verify_telemetry_bundle(tel_dir)
            self.assertTrue(any("Missing required telemetry file" in e for e in errs_missing))

    def test_staged_compose_readiness_telemetry_and_flushed_progress_markers_without_secrets(self):
        import io
        from contextlib import redirect_stdout
        from tests.integration.openwebui_cve_lab.docker_manager import (
            ResourceTelemetrySampler,
            _run_staged_compose_up,
            emit_progress,
        )

        cmds: List[List[str]] = []
        samples: List[Dict[str, Any]] = []
        secret_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ4In0.SecretJwtSig"

        def fake_staged_exec(cmd, env=None):
            cmds.append(cmd)
            if cmd[:3] == ["df", "-h", "/"]:
                return 0, "/dev/root 14G 7.5G 6.5G 54% /", ""
            if cmd[:2] == ["free", "-h"]:
                return 0, "Mem: 7.8Gi 2.1Gi 5.7Gi\n", ""
            if cmd[:3] == ["docker", "system", "df"]:
                return 0, "TYPE TOTAL\nImages 5", ""
            if cmd[:2] == ["docker", "ps"]:
                return 0, "cid-1\ncid-2" if "-q" in cmd else "milvus\trunning\tUp 10s (healthy)", ""
            if cmd[:2] == ["docker", "stats"]:
                return 0, "milvus\t1.2GiB / 7.8GiB\t15.0%\t12.0%", ""
            if cmd[:1] == ["docker"] and "Authorization: Bearer" in str(cmd):
                return 0, "", ""
            return 0, f"Authorization: Bearer {secret_tok}", ""

        buf = io.StringIO()
        with redirect_stdout(buf):
            emit_progress("Initial resource preflight", f"Authorization: Bearer {secret_tok}")
            _run_staged_compose_up(
                base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", "p1", "--profile", "milvus"],
                profiles=["milvus"],
                project_name="p1",
                merged_env={"MINIO_SECRET_KEY": secret_tok},
                exec_fn=fake_staged_exec,
                telemetry_samples=samples,
                sampler_interval_seconds=60.0,
            )
            sampler = ResourceTelemetrySampler(project_name="p1", exec_fn=fake_staged_exec)
            s = sampler.sample_once()

        out_text = buf.getvalue()
        self.assertNotIn(secret_tok, out_text)
        self.assertIn("Image pulls", out_text)
        self.assertIn("Compose project creation", out_text)
        self.assertIn("MinIO readiness", out_text)
        self.assertIn("etcd readiness", out_text)
        self.assertIn("Milvus readiness", out_text)
        self.assertIn("Telemetry sample", out_text)
        self.assertGreaterEqual(len(samples), 1)
        self.assertIn("disk_root", s)

        # Verify workflow pins ubuntu-24.04 and unbuffered python -u (present in repo checkouts)
        wf_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "live-validation.yml"
        if wf_path.is_file():
            wf_text = wf_path.read_text(encoding="utf-8")
            self.assertIn("runs-on: ubuntu-24.04", wf_text)
            self.assertIn("PYTHONUNBUFFERED", wf_text)
            self.assertIn("python -u tests/integration/openwebui_cve_lab/runner.py", wf_text)
            self.assertIn("Capture Post-Failure Host Resource & OOM Diagnostics", wf_text)
            self.assertIn("verify_ci_evidence_tree", wf_text)

    def test_default_exec_timeout_process_cleanup_and_bounded_tail_output(self):
        import os
        import sys
        from tests.integration.openwebui_cve_lab.docker_manager import (
            MAX_CAPTURED_OUTPUT_BYTES,
            TIMEOUT_COMPOSE_UP_SECONDS,
            TIMEOUT_DOCKER_INSPECT_SECONDS,
            TIMEOUT_DOCKER_PULL_SECONDS,
            TIMEOUT_DOCKER_RM_SECONDS,
            TIMEOUT_TELEMETRY_CMD_SECONDS,
            _default_exec,
            _timeout_for_command,
            evict_target_image,
        )

        # Verify explicit command-specific timeout constants
        self.assertEqual(_timeout_for_command(["docker", "compose", "-f", "compose.yaml", "pull"]), TIMEOUT_DOCKER_PULL_SECONDS)
        self.assertEqual(_timeout_for_command(["docker", "compose", "--profile", "milvus", "up", "-d"]), TIMEOUT_COMPOSE_UP_SECONDS)
        self.assertEqual(_timeout_for_command(["docker", "image", "rm", "img"]), TIMEOUT_DOCKER_RM_SECONDS)
        self.assertEqual(_timeout_for_command(["docker", "image", "inspect", "img"]), TIMEOUT_DOCKER_INSPECT_SECONDS)
        self.assertEqual(_timeout_for_command(["df", "-h", "/"]), TIMEOUT_TELEMETRY_CMD_SECONDS)
        self.assertGreater(TIMEOUT_DOCKER_PULL_SECONDS, TIMEOUT_DOCKER_INSPECT_SECONDS)
        self.assertGreater(MAX_CAPTURED_OUTPUT_BYTES, 1024)

        # 1. Timeout kills process ignoring SIGTERM (SIGTERM -> SIGKILL escalation) and reaps child
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "child.pid"
            child_code = (
                "import os, signal, time, pathlib; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); "
                "time.sleep(30)"
            )
            rc, _, err = _default_exec(
                [sys.executable, "-c", child_code],
                timeout=0.25,
                grace_seconds=0.1,
            )
            self.assertEqual(rc, 124)
            self.assertIn("COMMAND_TIMEOUT", err)
            if pid_file.is_file():
                pid = int(pid_file.read_text().strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

        # 2. Large stdout/stderr emissions are drained cleanly without deadlock and bounded to tail bytes
        emit_code = (
            "import sys; "
            "sys.stdout.write('HEAD_OUT_' + ('X' * 65536) + 'TAIL_OUT_END\\n'); sys.stdout.flush(); "
            "sys.stderr.write('HEAD_ERR_' + ('Y' * 65536) + 'TAIL_ERR_END\\n'); sys.stderr.flush()"
        )
        rc2, out2, err2 = _default_exec(
            [sys.executable, "-c", emit_code],
            timeout=5.0,
            max_output_bytes=512,
        )
        self.assertEqual(rc2, 0)
        self.assertIn("[OUTPUT TRUNCATED to last 512 bytes]", out2)
        self.assertIn("TAIL_OUT_END", out2)
        self.assertNotIn("HEAD_OUT_", out2)
        self.assertLessEqual(len(out2.encode("utf-8")), 512 + 64)
        self.assertIn("[OUTPUT TRUNCATED to last 512 bytes]", err2)
        self.assertIn("TAIL_ERR_END", err2)
        self.assertNotIn("HEAD_ERR_", err2)
        self.assertLessEqual(len(err2.encode("utf-8")), 512 + 64)

        # 3. Inspect timeout during post-removal verification must fail closed, never report absent
        vuln_ref = "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64)
        vuln_id = "sha256:" + ("b" * 64)
        calls = {"inspect": 0}

        def timeout_inspect_exec(cmd, env=None):
            if cmd[:3] == ["docker", "ps", "-a"]:
                return 0, "", ""
            if cmd[:3] == ["docker", "image", "inspect"]:
                calls["inspect"] += 1
                if calls["inspect"] == 1:
                    return 0, vuln_id, ""
                return 124, "", "COMMAND_TIMEOUT after 30s (docker)"
            if cmd[:3] == ["docker", "image", "rm"]:
                return 0, f"Deleted: {vuln_id}", ""
            return 0, "ok", ""

        res = evict_target_image(vuln_ref, cleanup_verified=True, exec_fn=timeout_inspect_exec)
        self.assertFalse(res.image_absence_verified)
        self.assertFalse(res.removed)

    def test_staged_compose_failure_preserves_original_error_and_attempts_cleanup(self):
        import io
        from contextlib import redirect_stdout
        from tests.integration.openwebui_cve_lab.docker_manager import (
            CleanupVerification,
            _run_staged_compose_up,
        )
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        # 1. Telemetry failure in error handler must never suppress original compose error
        def exec_fail_up_and_telemetry(cmd, env=None):
            if cmd[:2] == ["docker", "compose"] and "pull" in cmd:
                return 0, "pulled", ""
            if cmd[:2] == ["docker", "compose"] and "up" in cmd:
                return 1, "", "ORIGINAL_MILVUS_HEALTHCHECK_FAILED Authorization: Bearer SecretTok!"
            if cmd[:2] == ["docker", "compose"] and ("ps" in cmd or "logs" in cmd):
                raise OSError("docker diag socket failure")
            raise TimeoutError("df/telemetry stalled")

        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(RuntimeError) as ctx:
                _run_staged_compose_up(
                    base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", "p1", "--profile", "milvus"],
                    profiles=["milvus"],
                    project_name="p1",
                    merged_env={},
                    exec_fn=exec_fail_up_and_telemetry,
                    sampler_interval_seconds=60.0,
                )
        err_msg = str(ctx.exception)
        self.assertIn("ORIGINAL_MILVUS_HEALTHCHECK_FAILED", err_msg)
        self.assertNotIn("SecretTok!", err_msg)

        # Even if sample_once itself raises RuntimeError/TimeoutError, safe_sample_once catches it,
        # emits diagnostic, and preserves the original compose RuntimeError.
        from tests.integration.openwebui_cve_lab.docker_manager import ResourceTelemetrySampler
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            with patch.object(ResourceTelemetrySampler, "sample_once", side_effect=RuntimeError("telemetry sampler boom")):
                with self.assertRaises(RuntimeError) as ctx2:
                    _run_staged_compose_up(
                        base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", "p1", "--profile", "milvus"],
                        profiles=["milvus"],
                        project_name="p1",
                        merged_env={},
                        exec_fn=exec_fail_up_and_telemetry,
                        sampler_interval_seconds=60.0,
                    )
        self.assertIn("ORIGINAL_MILVUS_HEALTHCHECK_FAILED", str(ctx2.exception))
        self.assertIn("Telemetry sample error: telemetry sampler boom", buf2.getvalue())

        # KeyboardInterrupt / SystemExit must propagate cleanly from safe_sample_once
        s = ResourceTelemetrySampler(project_name="p1", exec_fn=lambda *a, **k: (0, "", ""))
        with patch.object(s, "sample_once", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                s.safe_sample_once()

        # 2. Telemetry failure during live compose error inside run_single_live_target still triggers scoped cleanup
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        cleanup_calls: List[str] = []

        def fake_cleanup(project_name, run_id):
            cleanup_calls.append(project_name)
            return CleanupVerification(run_id=run_id, project_name=project_name, cleanup_verified=True)

        def fail_compose_and_telemetry(project_name, env_vars, profiles=None, extra_compose_files=None):
            _run_staged_compose_up(
                base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", project_name, "--profile", "milvus"],
                profiles=profiles or [],
                project_name=project_name,
                merged_env=env_vars,
                exec_fn=exec_fail_up_and_telemetry,
                sampler_interval_seconds=60.0,
            )

        with tempfile.TemporaryDirectory() as tmp:
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "28.0.0", None)), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", return_value=("ghcr.io/o/w:v0.9.5@sha256:" + ("1" * 64), "sha256:" + ("1" * 64))), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19991), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=fail_compose_and_telemetry), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", side_effect=fake_cleanup):
                out = run_single_live_target(spec, spec.vulnerable, Path(tmp), "ci_generated_live")

        self.assertEqual(len(cleanup_calls), 1)
        self.assertEqual(out["observed"], "INCONCLUSIVE")
        self.assertFalse(out["passed"])
        self.assertTrue(out["cleanup_verified"])

    def test_telemetry_bundle_strict_validation_duplicates_traversal_symlinks_unexpected(self):
        import os
        from tests.integration.openwebui_cve_lab.provenance import (
            sha256_bytes,
            verify_telemetry_bundle,
            write_telemetry_bundle,
        )

        # Path traversal filename rejected by writer and verifier
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tel_dir = root / "cve-2026-54019" / "telemetry"
            for bad_name in ("../evil.json", "/etc/passwd", "sub/a.json", "sub\\a.json", ".", "..", ""):
                with self.assertRaises(ValueError):
                    write_telemetry_bundle(tel_dir, bad_name, {"k": 1}, cve_id="CVE-2026-54019", evidence_classification="ci_generated_live")
                self.assertTrue(verify_telemetry_bundle(tel_dir, required_filename=bad_name))

            write_telemetry_bundle(
                tel_dir,
                "between-targets.json",
                {"cve_id": "CVE-2026-54019", "token": "Bearer raw-jwt-secret"},
                cve_id="CVE-2026-54019",
                evidence_classification="ci_generated_live",
            )
            self.assertNotIn("raw-jwt-secret", (tel_dir / "between-targets.json").read_text(encoding="utf-8"))
            self.assertEqual(verify_telemetry_bundle(tel_dir, evidence_root=root), [])

            # Snapshot valid bytes for isolated negative checks
            valid_data = (tel_dir / "between-targets.json").read_bytes()
            valid_man = (tel_dir / "telemetry-manifest.json").read_bytes()
            valid_sums = (tel_dir / "SHA256SUMS.txt").read_bytes()

            def _restore():
                (tel_dir / "between-targets.json").write_bytes(valid_data)
                (tel_dir / "telemetry-manifest.json").write_bytes(valid_man)
                (tel_dir / "SHA256SUMS.txt").write_bytes(valid_sums)
                for p in tel_dir.iterdir():
                    if p.name not in ("between-targets.json", "telemetry-manifest.json", "SHA256SUMS.txt"):
                        if p.is_dir() and not p.is_symlink():
                            p.rmdir()
                        else:
                            p.unlink()
                    else:
                        os.chmod(str(p), 0o600)

            # 1. Duplicate entry in SHA256SUMS.txt (even when final duplicate has valid hash) must fail
            dup_line = f"{'0' * 64}  between-targets.json\n".encode("utf-8") + valid_sums
            (tel_dir / "SHA256SUMS.txt").write_bytes(dup_line)
            os.chmod(str(tel_dir / "SHA256SUMS.txt"), 0o600)
            self.assertTrue(any("Duplicate" in e for e in verify_telemetry_bundle(tel_dir, evidence_root=root)))
            _restore()

            # 2. Extra/unexpected entry in SHA256SUMS.txt must fail
            (tel_dir / "SHA256SUMS.txt").write_bytes(valid_sums + f"{'a' * 64}  extra.json\n".encode("utf-8"))
            os.chmod(str(tel_dir / "SHA256SUMS.txt"), 0o600)
            self.assertTrue(verify_telemetry_bundle(tel_dir, evidence_root=root))
            _restore()

            # 3. Invalid digest length/characters in SHA256SUMS.txt must fail
            (tel_dir / "SHA256SUMS.txt").write_bytes(b"ZZZZ  between-targets.json\n")
            os.chmod(str(tel_dir / "SHA256SUMS.txt"), 0o600)
            self.assertTrue(any("Malformed" in e for e in verify_telemetry_bundle(tel_dir, evidence_root=root)))
            _restore()

            # 4. Duplicate JSON key in telemetry-manifest.json and between-targets.json must fail
            raw_man_text = valid_man.decode("utf-8")
            dup_man_text = raw_man_text.replace('"cve_id": "CVE-2026-54019",', '"cve_id": "CVE-2026-54019",\n  "cve_id": "EVIL",')
            dup_man_bytes = dup_man_text.encode("utf-8")
            (tel_dir / "telemetry-manifest.json").write_bytes(dup_man_bytes)
            os.chmod(str(tel_dir / "telemetry-manifest.json"), 0o600)
            new_sums = f"{sha256_bytes(valid_data)}  between-targets.json\n{sha256_bytes(dup_man_bytes)}  telemetry-manifest.json\n"
            (tel_dir / "SHA256SUMS.txt").write_bytes(new_sums.encode("utf-8"))
            os.chmod(str(tel_dir / "SHA256SUMS.txt"), 0o600)
            self.assertTrue(any("Duplicate JSON key" in e for e in verify_telemetry_bundle(tel_dir, evidence_root=root)))
            _restore()

            # 5. Unexpected extra file and nested directory inside telemetry/ must fail
            (tel_dir / "rogue.txt").write_text("oops", encoding="utf-8")
            self.assertTrue(any("Unexpected entry" in e for e in verify_telemetry_bundle(tel_dir, evidence_root=root)))
            _restore()
            (tel_dir / "nested").mkdir()
            self.assertTrue(any("Unexpected entry" in e for e in verify_telemetry_bundle(tel_dir, evidence_root=root)))
            _restore()

            # 6. Symlink file substitution and symlink parent directory from evidence_root must fail
            outside = root / "outside.json"
            outside.write_bytes(valid_data)
            os.chmod(str(outside), 0o600)
            (tel_dir / "between-targets.json").unlink()
            (tel_dir / "between-targets.json").symlink_to(outside)
            self.assertTrue(any("symlink" in e.lower() for e in verify_telemetry_bundle(tel_dir, evidence_root=root)))
            _restore()

            sym_cve = root / "sym-cve"
            sym_cve.symlink_to(root / "cve-2026-54019")
            self.assertTrue(any("symlink" in e.lower() for e in verify_telemetry_bundle(sym_cve / "telemetry", evidence_root=root)))

    def test_verify_ci_evidence_tree_detects_orphaned_missing_and_interrupted_bundles(self):
        from tests.integration.openwebui_cve_lab.provenance import (
            verify_ci_evidence_tree,
            write_evidence_bundle,
            write_telemetry_bundle,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Interrupted before any manifest or telemetry was created
            ok_int_fail, msg_int = verify_ci_evidence_tree(root, lab_outcome="failure")
            self.assertTrue(ok_int_fail)
            self.assertIn("Skipping", msg_int)
            ok_int_succ, _ = verify_ci_evidence_tree(root, lab_outcome="success")
            self.assertFalse(ok_int_succ)

            # Orphaned between-targets.json without telemetry-manifest.json fails even on lab failure
            tel_dir = root / "cve-2026-54019" / "telemetry"
            tel_dir.mkdir(mode=0o700, parents=True)
            (tel_dir / "between-targets.json").write_text('{"cve_id":"CVE-2026-54019"}\n', encoding="utf-8")
            import os
            os.chmod(str(tel_dir / "between-targets.json"), 0o600)
            ok_orphan, msg_orphan = verify_ci_evidence_tree(root, lab_outcome="failure")
            self.assertFalse(ok_orphan)
            self.assertIn("Missing required telemetry file", msg_orphan)

            # Write vulnerable manifest without telemetry dir -> Incomplete evidence failure
            (tel_dir / "between-targets.json").unlink()
            tel_dir.rmdir()
            vuln_dir = root / "cve-2026-54019" / "vulnerable"
            write_evidence_bundle(
                output_dir=vuln_dir,
                artifacts={"cve-2026-54019-vulnerable.json": {"status": "compromised"}},
                manifest_kwargs={
                    "run_id": "r1",
                    "evidence_classification": "ci_generated_live",
                    "firedamp_commit_sha": "deadbeef",
                    "cve_id": "CVE-2026-54019",
                    "probe_id": "cve54019",
                    "target_product": "openwebui",
                    "target_version": "0.9.5",
                    "immutable_image_digest": "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64),
                    "config_hash": "a" * 64,
                    "backend_type": "milvus",
                    "preconditions": [],
                    "docker_version": "28.0.0",
                    "started_at": "2026-01-01T00:00:00+00:00",
                    "completed_at": "2026-01-01T00:01:00+00:00",
                    "expected_result": "COMPROMISED",
                    "observed_result": "COMPROMISED",
                    "canary_verification": {"ok": True},
                    "baseline_verification": {"ok": True},
                    "cleanup_verification": {"cleanup_verified": True},
                },
            )
            ok_missing_tel, msg_missing_tel = verify_ci_evidence_tree(root, lab_outcome="success")
            self.assertFalse(ok_missing_tel)
            self.assertIn("without required telemetry bundle", msg_missing_tel)

            # Adding complete valid telemetry bundle makes CI evidence verification pass
            write_telemetry_bundle(
                tel_dir,
                "between-targets.json",
                {"cve_id": "CVE-2026-54019", "host_telemetry": {}},
                cve_id="CVE-2026-54019",
                evidence_classification="ci_generated_live",
            )
            ok_full, msg_full = verify_ci_evidence_tree(root, lab_outcome="success")
            self.assertTrue(ok_full, msg_full)
            self.assertIn("1 telemetry bundle(s)", msg_full)

    def test_milvus_minio_credentials_wiring_in_compose_and_runner(self):
        import os
        import subprocess
        import yaml
        from tests.integration.openwebui_cve_lab.cve_pairs import DEPENDENCY_IMAGES
        from tests.integration.openwebui_cve_lab.docker_manager import CleanupVerification
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        self.assertEqual(DEPENDENCY_IMAGES["milvus"], "milvusdb/milvus:v2.5.4")

        compose_path = Path(__file__).resolve().parents[1] / "tests" / "integration" / "openwebui_cve_lab" / "compose.yaml"
        milvus_override_path = Path(__file__).resolve().parents[1] / "tests" / "integration" / "openwebui_cve_lab" / "compose.milvus.yaml"
        raw_compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

        minio_env_cfg = raw_compose["services"]["minio"]["environment"]
        self.assertEqual(minio_env_cfg["MINIO_ACCESS_KEY"], "${MINIO_ACCESS_KEY:-minioadmin}")
        self.assertEqual(minio_env_cfg["MINIO_SECRET_KEY"], "${MINIO_SECRET_KEY:?MINIO_SECRET_KEY is required}")

        milvus_env_cfg = raw_compose["services"]["milvus-standalone"]["environment"]
        self.assertEqual(milvus_env_cfg["MINIO_ACCESS_KEY_ID"], "${MINIO_ACCESS_KEY:-minioadmin}")
        self.assertEqual(milvus_env_cfg["MINIO_SECRET_ACCESS_KEY"], "${MINIO_SECRET_KEY:?MINIO_SECRET_KEY must be set}")
        self.assertNotIn("MINIO_ACCESS_KEY", milvus_env_cfg)
        self.assertNotIn("MINIO_SECRET_KEY", milvus_env_cfg)

        # Render via docker compose config (no daemon/containers started) with runner-provided env
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        captured_env: Dict[str, str] = {}

        def capture_compose(project_name, env_vars, profiles=None, extra_compose_files=None):
            captured_env.update(env_vars)

        with tempfile.TemporaryDirectory() as tmp:
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "28.0.0", None)), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", return_value=("ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64), "sha256:" + ("1" * 64))), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19888), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=capture_compose), \
                 patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready"), \
                 patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("admin", "alice", "pw1", "bob", "pw2", ["pw1", "pw2"])), \
                 patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=_SimulatedDifferentialAdapter("CVE-2026-54019", True)), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", return_value=CleanupVerification(run_id="r", project_name="p", cleanup_verified=True)):
                run_single_live_target(spec, spec.vulnerable, Path(tmp))

        self.assertTrue(captured_env.get("MINIO_SECRET_KEY"))
        render_env = dict(os.environ)
        render_env.update(captured_env)
        rendered = subprocess.run(
            [
                "docker", "compose",
                "-f", str(compose_path),
                "-f", str(milvus_override_path),
                "--profile", "milvus",
                "config",
            ],
            env=render_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        cfg = yaml.safe_load(rendered.stdout)
        rendered_minio = cfg["services"]["minio"]["environment"]
        rendered_milvus = cfg["services"]["milvus-standalone"]["environment"]
        self.assertEqual(rendered_minio["MINIO_ACCESS_KEY"], rendered_milvus["MINIO_ACCESS_KEY_ID"])
        self.assertEqual(rendered_minio["MINIO_SECRET_KEY"], rendered_milvus["MINIO_SECRET_ACCESS_KEY"])
        self.assertEqual(rendered_milvus["MINIO_SECRET_ACCESS_KEY"], captured_env["MINIO_SECRET_KEY"])

    def test_head_tail_bounded_log_capture_preserves_fatal_header_and_bounds_bytes(self):
        import sys
        from tests.integration.openwebui_cve_lab.docker_manager import (
            ComposeStartupError,
            MAX_DIAGNOSTIC_LOG_BYTES,
            _default_exec,
            _run_staged_compose_up,
            format_bounded_head_tail_log,
        )

        self.assertGreaterEqual(MAX_DIAGNOSTIC_LOG_BYTES, 64 * 1024)

        # 1. Head + fatal header near start + tail preserved in subprocess _default_exec(capture_mode="head_tail")
        head_banner = "milvus-standalone-1  | 2026-12-07T08:47:00Z INFO startup begin\n"
        fatal_banner = (
            "milvus-standalone-1  | 2026-12-07T08:47:01Z SIGABRT: abort\n"
            "milvus-standalone-1  | goroutine 1 [running]:\n"
            "milvus-standalone-1  | github.com/milvus-io/milvus/cmd/roles.Run()\n"
        )
        middle_unit = "milvus-standalone-1  | 2026-12-07T08:47:10Z MIDDLE_PAD_LINE\n"
        deep_middle_unit = "milvus-standalone-1  | 2026-12-07T08:47:20Z DEEP_MIDDLE_SENTINEL\n"
        tail_banner = (
            "milvus-standalone-1  | goroutine 811 [select]:\n"
            "milvus-standalone-1  | QuotaCenter.collectMetrics rootcoord/util.go:239\n"
        )
        limit = 2048
        emit_code = (
            "import sys; "
            f"sys.stdout.write({head_banner!r} + {fatal_banner!r} + ({middle_unit!r} * 50) + ({deep_middle_unit!r} * 2500) + ({middle_unit!r} * 50) + {tail_banner!r}); "
            "sys.stdout.flush()"
        )
        rc, out, err = _default_exec(
            [sys.executable, "-c", emit_code],
            timeout=5.0,
            max_output_bytes=limit,
            capture_mode="head_tail",
        )
        self.assertEqual(rc, 0, err)
        self.assertLessEqual(len(out.encode("utf-8")), limit)
        self.assertIn("INFO startup begin", out)
        self.assertIn("SIGABRT: abort", out)
        self.assertIn("github.com/milvus-io/milvus/cmd/roles.Run()", out)
        self.assertIn("QuotaCenter.collectMetrics", out)
        self.assertIn("[LOG TRUNCATED: omitted", out)
        self.assertNotIn("DEEP_MIDDLE_SENTINEL", out)

        # 2. Fatal header appearing deep in omitted middle is also preserved inside byte limit
        middle_fatal_log = (
            ("milvus-standalone-1  | 2026-12-07T08:47:00Z BOOT_HEAD_MARKER\n" * 60)
            + ("milvus-standalone-1  | EARLY_OMIT_SENTINEL\n" * 2000)
            + "milvus-standalone-1  | fatal error: unexpected signal during runtime execution\n"
            + "milvus-standalone-1  | goroutine 42 [syscall]:\n"
            + ("milvus-standalone-1  | POST_FATAL_FRAME_LINE\n" * 50)
            + ("milvus-standalone-1  | DEEP_LATE_OMIT_SENTINEL\n" * 2000)
            + ("milvus-standalone-1  | NEAR_TAIL_FRAME\n" * 80)
            + "milvus-standalone-1  | goroutine 999 TAIL_FINAL_FRAME\n"
        )
        rendered_mid, meta_mid = format_bounded_head_tail_log(middle_fatal_log, max_bytes=4096)
        self.assertLessEqual(len(rendered_mid.encode("utf-8")), 4096)
        self.assertTrue(meta_mid["truncated"])
        self.assertTrue(meta_mid["fatal_excerpt_preserved"])
        self.assertIn("BOOT_HEAD_MARKER", rendered_mid)
        self.assertIn("fatal error: unexpected signal during runtime execution", rendered_mid)
        self.assertIn("TAIL_FINAL_FRAME", rendered_mid)
        self.assertNotIn("EARLY_OMIT_SENTINEL", rendered_mid)
        self.assertNotIn("DEEP_LATE_OMIT_SENTINEL", rendered_mid)

        # 3. _run_staged_compose_up calls docker compose logs --no-color --timestamps (never --tail 40)
        seen_cmds: List[List[str]] = []
        big_compose_log = (
            "milvus-standalone-1  | 2026-12-07T08:47:00Z MILVUS_HEAD_START\n"
            "milvus-standalone-1  | 2026-12-07T08:47:02Z panic: initial fatal failure frame\n"
            + ("milvus-standalone-1  | EDGE_PAD\n" * 40)
            + ("milvus-standalone-1  | COMPOSE_MIDDLE_OMIT\n" * 250)
            + ("milvus-standalone-1  | EDGE_PAD\n" * 40)
            + "milvus-standalone-1  | 2026-12-07T08:47:50Z QuotaCenter.collectMetrics TAIL_END\n"
        )

        def fake_fail_exec(cmd, env=None):
            seen_cmds.append(list(cmd))
            if "pull" in cmd:
                return 0, "pulled", ""
            if "up" in cmd and "milvus-standalone" in cmd:
                return 1, "", "container milvus-standalone exited (134)"
            if "up" in cmd:
                return 0, "ok", ""
            if "ps" in cmd:
                return 0, "milvus-standalone Exited (134)", ""
            if "logs" in cmd:
                return 0, big_compose_log, ""
            return 0, "ok", ""

        with self.assertRaises(ComposeStartupError) as ctx:
            _run_staged_compose_up(
                base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", "p1", "--profile", "milvus"],
                profiles=["milvus"],
                project_name="p1",
                merged_env={"MINIO_SECRET_KEY": "SuperSecretMinio99"},
                exec_fn=fake_fail_exec,
                sampler_interval_seconds=60.0,
                max_log_bytes=2048,
            )

        logs_cmds = [c for c in seen_cmds if "logs" in c]
        self.assertEqual(len(logs_cmds), 1)
        self.assertIn("--no-color", logs_cmds[0])
        self.assertIn("--timestamps", logs_cmds[0])
        self.assertNotIn("--tail", logs_cmds[0])
        self.assertLessEqual(len(ctx.exception.logs_text.encode("utf-8")), 2048)
        self.assertIn("MILVUS_HEAD_START", ctx.exception.logs_text)
        self.assertIn("panic: initial fatal failure frame", ctx.exception.logs_text)
        self.assertIn("TAIL_END", ctx.exception.logs_text)
        self.assertNotIn("COMPOSE_MIDDLE_OMIT", ctx.exception.logs_text)
        self.assertTrue(ctx.exception.log_capture_meta["truncated"])

    def test_milvus_diagnostic_timeout_redaction_cleanup_and_manifest_checksums(self):
        import os
        import stat
        from tests.integration.openwebui_cve_lab.docker_manager import (
            CleanupVerification,
            ComposeStartupError,
            _run_staged_compose_up,
        )
        from tests.integration.openwebui_cve_lab.provenance import (
            sha256_file,
            validate_manifest_schema,
            verify_ci_evidence_tree,
            write_telemetry_bundle,
        )
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        custom_ak = "CustomAccessKey991"

        # Case A: diagnostic log capture times out / fails -> preserves original Compose error & runs cleanup
        for diag_mode in ("timeout", "exception"):
            cleanup_calls: List[str] = []

            def fake_cleanup(project_name, run_id, _calls=cleanup_calls):
                _calls.append(project_name)
                return CleanupVerification(run_id=run_id, project_name=project_name, cleanup_verified=True)

            def fail_milvus_stage(project_name, env_vars, profiles=None, extra_compose_files=None, _mode=diag_mode):
                sec = env_vars["MINIO_SECRET_KEY"]
                wsec = env_vars["WEBUI_SECRET_KEY"]

                def _exec(cmd, env=None):
                    if "pull" in cmd:
                        return 0, "ok", ""
                    if "up" in cmd and "milvus-standalone" in cmd:
                        return 1, "", f"ORIGINAL_MILVUS_COMPOSE_FAILURE secret={sec} ak={custom_ak}"
                    if "up" in cmd:
                        return 0, "ok", ""
                    if "ps" in cmd:
                        return 0, f"milvus-standalone Exited (134) webui={wsec}", ""
                    if "logs" in cmd:
                        if _mode == "timeout":
                            return 124, f"milvus-standalone-1 | partial_head {sec}", "COMMAND_TIMEOUT after 30s (docker)"
                        raise OSError(f"logs socket failure {sec}")
                    return 0, "ok", ""

                _run_staged_compose_up(
                    base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", project_name, "--profile", "milvus"],
                    profiles=profiles or [],
                    project_name=project_name,
                    merged_env={**env_vars, "MINIO_ACCESS_KEY": custom_ak},
                    exec_fn=_exec,
                    sampler_interval_seconds=60.0,
                    max_log_bytes=2048,
                )

            with tempfile.TemporaryDirectory() as tmp:
                with patch.dict(os.environ, {"MINIO_ACCESS_KEY": custom_ak}, clear=False), \
                     patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "28.0.0", None)), \
                     patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", return_value=("ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64), "sha256:" + ("1" * 64))), \
                     patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19888), \
                     patch("tests.integration.openwebui_cve_lab.runner.secrets.token_urlsafe", side_effect=["WebUISecretValueXYZ", "MinioSecretValueXYZ"]), \
                     patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=fail_milvus_stage), \
                     patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", side_effect=fake_cleanup):
                    out = run_single_live_target(spec, spec.vulnerable, Path(tmp), "ci_generated_live")

                self.assertEqual(len(cleanup_calls), 1)
                self.assertTrue(out["cleanup_verified"])
                self.assertEqual(out["observed"], "INCONCLUSIVE")
                self.assertFalse(out["passed"])
                diag_path = Path(out["diagnostic_artifact_path"])
                self.assertTrue(diag_path.is_file())
                self.assertEqual(stat.S_IMODE(diag_path.stat().st_mode), 0o600)

                diag_text = diag_path.read_text(encoding="utf-8")
                self.assertIn("ORIGINAL_MILVUS_COMPOSE_FAILURE", diag_text)
                self.assertIn("log_capture_ok=False", diag_text)
                if diag_mode == "timeout":
                    self.assertIn("COMMAND_TIMEOUT", diag_text)
                else:
                    self.assertIn("logs-diag-error", diag_text)

                # Secrets must NEVER appear anywhere in diagnostics, reports, manifest, or checksums
                manifest_path = Path(out["manifest_path"])
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(validate_manifest_schema(manifest), [])
                diag_name = diag_path.name
                self.assertIn(diag_name, manifest["sanitized_artifacts"])
                self.assertIn(diag_name, manifest["sha256_checksums"])
                self.assertEqual(manifest["sha256_checksums"][diag_name], sha256_file(diag_path))
                sums_text = (manifest_path.parent / "SHA256SUMS.txt").read_text(encoding="utf-8")
                self.assertIn(f"{sha256_file(diag_path)}  {diag_name}", sums_text)

                probe_report = json.loads((manifest_path.parent / "cve-2026-54019-vulnerable.json").read_text(encoding="utf-8"))
                self.assertIn("ORIGINAL_MILVUS_COMPOSE_FAILURE", probe_report["reason"])
                self.assertEqual(probe_report["diagnostic_artifact"], diag_name)
                # Exit code 134 alone must never be labeled as proving OOM or a specific fatal mechanism
                self.assertNotIn("OOMKilled", diag_text)

                for leaked in ("WebUISecretValueXYZ", "MinioSecretValueXYZ", custom_ak):
                    self.assertNotIn(leaked, diag_text)
                    self.assertNotIn(leaked, json.dumps(probe_report))
                    self.assertNotIn(leaked, manifest_path.read_text(encoding="utf-8"))

                # Accompanied by telemetry bundle, CI evidence verifier must verify the diagnostic artifact too
                write_telemetry_bundle(
                    Path(tmp) / "cve-2026-54019" / "telemetry",
                    "between-targets.json",
                    {"cve_id": "CVE-2026-54019", "host_telemetry": {}},
                    cve_id="CVE-2026-54019",
                    evidence_classification="ci_generated_live",
                )
                ok_tree, msg_tree = verify_ci_evidence_tree(Path(tmp), lab_outcome="failure")
                self.assertTrue(ok_tree, msg_tree)

    def test_partial_log_output_with_nonzero_rc_marks_incomplete_capture_and_keeps_cleanup(self):
        from tests.integration.openwebui_cve_lab.docker_manager import (
            CleanupVerification,
            ComposeStartupError,
            _run_staged_compose_up,
        )
        from tests.integration.openwebui_cve_lab.provenance import (
            sha256_file,
            validate_manifest_schema,
        )
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        cleanup_calls: List[str] = []

        def fake_cleanup(project_name, run_id):
            cleanup_calls.append(project_name)
            return CleanupVerification(run_id=run_id, project_name=project_name, cleanup_verified=True)

        def fail_partial_logs(project_name, env_vars, profiles=None, extra_compose_files=None):
            sec = env_vars["MINIO_SECRET_KEY"]

            def _exec(cmd, env=None):
                if "pull" in cmd:
                    return 0, "ok", ""
                if "up" in cmd and "milvus-standalone" in cmd:
                    return 1, "", "ORIGINAL_COMPOSE_ERR container milvus-standalone exited (134)"
                if "up" in cmd:
                    return 0, "ok", ""
                if "ps" in cmd:
                    return 0, "milvus-standalone Exited (134)", ""
                if "logs" in cmd:
                    return 1, f"milvus-standalone-1 | PARTIAL_STARTUP_LINE secret={sec}", "daemon stream aborted"
                return 0, "ok", ""

            _run_staged_compose_up(
                base_cmd=["docker", "compose", "-f", "compose.yaml", "--project-name", project_name, "--profile", "milvus"],
                profiles=profiles or [],
                project_name=project_name,
                merged_env=env_vars,
                exec_fn=_exec,
                sampler_interval_seconds=60.0,
                max_log_bytes=4096,
            )

        with tempfile.TemporaryDirectory() as tmp:
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "28.0.0", None)), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", return_value=("ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64), "sha256:" + ("1" * 64))), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19888), \
                 patch("tests.integration.openwebui_cve_lab.runner.secrets.token_urlsafe", side_effect=["WebUIPartialSec1", "MinioPartialSec1"]), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack", side_effect=fail_partial_logs), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project", side_effect=fake_cleanup):
                out = run_single_live_target(spec, spec.vulnerable, Path(tmp), "ci_generated_live")

            self.assertEqual(len(cleanup_calls), 1)
            self.assertTrue(out["cleanup_verified"])
            diag_path = Path(out["diagnostic_artifact_path"])
            diag_text = diag_path.read_text(encoding="utf-8")
            self.assertIn("ORIGINAL_COMPOSE_ERR", diag_text)
            self.assertIn("PARTIAL_STARTUP_LINE", diag_text)
            self.assertIn("log_capture_ok=False", diag_text)
            self.assertIn("log_capture_rc=1", diag_text)
            self.assertIn("incomplete_capture", diag_text)
            self.assertNotIn("MinioPartialSec1", diag_text)
            manifest = json.loads(Path(out["manifest_path"]).read_text(encoding="utf-8"))
            self.assertEqual(validate_manifest_schema(manifest), [])
            self.assertEqual(manifest["sha256_checksums"][diag_path.name], sha256_file(diag_path))

    def test_fatal_header_detection_chunks_head_boundary_middle_multiple_and_utf8(self):
        from tests.integration.openwebui_cve_lab.docker_manager import (
            _BoundedHeadTailBuffer,
            _StreamingSecretRedactor,
            format_bounded_head_tail_log,
        )

        # 1. Fatal header split across tiny 7-byte read chunks
        limit = 2048
        chunk_split_stream = (
            ("A" * 400 + "\n")
            + ("B" * 2000 + "\n")
            + "milvus-standalone-1 | 2026-12-07T08:47:11Z fatal error: split_chunk_crash\n"
            + "goroutine 7 [running]:\nframe_alpha()\n"
            + ("C" * 3000 + "\n")
            + "TAIL_END_MARKER\n"
        ).encode("utf-8")
        buf1 = _BoundedHeadTailBuffer(limit)
        for i in range(0, len(chunk_split_stream), 7):
            buf1.feed(chunk_split_stream[i : i + 7])
        rendered1, meta1 = buf1.render()
        self.assertLessEqual(len(rendered1.encode("utf-8")), limit)
        self.assertTrue(meta1["truncated"])
        self.assertTrue(meta1["fatal_excerpt_preserved"])
        self.assertIn("fatal error: split_chunk_crash", rendered1)
        self.assertIn("TAIL_END_MARKER", rendered1)

        # 2. Fatal header crossing exact head_limit (limit // 2 == 1024) boundary
        prefix_to_border = ("H" * 1019) + "\n"  # 1020 bytes -> next line crosses 1024!
        cross_stream = (
            prefix_to_border
            + "SIGABRT: abort_at_head_border\ngoroutine 1 [syscall]:\nfirst_border_frame()\n"
            + ("M" * 4000 + "\n")
            + ("Z" * 1200 + "TAIL_AFTER_BORDER\n")
        ).encode("utf-8")
        buf2 = _BoundedHeadTailBuffer(limit)
        buf2.feed(cross_stream)
        rendered2, meta2 = buf2.render()
        self.assertLessEqual(len(rendered2.encode("utf-8")), limit)
        self.assertTrue(meta2["fatal_excerpt_preserved"])
        self.assertIn("SIGABRT: abort_at_head_border", rendered2)
        self.assertIn("first_border_frame()", rendered2)
        self.assertIn("TAIL_AFTER_BORDER", rendered2)

        # 3. Multiple fatal headers -> preserves first fatal header with bounded fatal_buf (never unbounded)
        multi_stream = (
            ("HEAD_INIT\n" * 150)
            + ("PAD_EARLY\n" * 500)
            + "panic: FIRST_FATAL_HEADER_KEEP\ngoroutine 3 [running]:\nfirst_panic_frame()\n"
            + ("PAD_BETWEEN\n" * 400)
            + "".join(f"panic: LATER_FATAL_{idx}\nframe_{idx}()\n" for idx in range(200))
            + ("TAIL_END\n" * 150)
        ).encode("utf-8")
        buf3 = _BoundedHeadTailBuffer(4096)
        for i in range(0, len(multi_stream), 256):
            buf3.feed(multi_stream[i : i + 256])
        rendered3, meta3 = buf3.render()
        self.assertLessEqual(len(rendered3.encode("utf-8")), 4096)
        self.assertLessEqual(len(buf3.fatal_buf), buf3._fatal_limit)
        self.assertIn("FIRST_FATAL_HEADER_KEEP", rendered3)
        self.assertNotIn("LATER_FATAL_50", rendered3)
        self.assertTrue(meta3["fatal_excerpt_preserved"])

        # 4. Multibyte UTF-8 characters split at 5-byte chunks & at truncation boundaries
        utf8_unit = "🚀中文_é_"
        utf8_stream = (
            ("HEAD_" + (utf8_unit * 80) + "\n")
            + ("MIDDLE_" + (utf8_unit * 1000) + "\n")
            + ("TAIL_" + (utf8_unit * 80) + "\n")
        ).encode("utf-8")
        buf4 = _BoundedHeadTailBuffer(2048)
        red4 = _StreamingSecretRedactor(buf4, secrets_to_redact=["UnusedSecretXYZ"])
        for i in range(0, len(utf8_stream), 5):
            red4.feed(utf8_stream[i : i + 5])
        red4.finish()
        rendered4, meta4 = buf4.render()
        encoded4 = rendered4.encode("utf-8")
        self.assertLessEqual(len(encoded4), 2048)
        self.assertEqual(encoded4.decode("utf-8"), rendered4)
        self.assertTrue(meta4["truncated"])
        self.assertIn("HEAD_🚀", rendered4)
        self.assertIn("_é_\n", rendered4 + "\n")

    def test_streaming_secret_redaction_split_chunks_boundaries_simultaneous_and_fallback(self):
        import os
        import sys
        from tests.integration.openwebui_cve_lab.docker_manager import (
            _BoundedHeadTailBuffer,
            _StreamingSecretRedactor,
            _default_exec,
            start_compose_stack,
        )

        secret_val = "SecretMinioSplitValue9876543210"
        frag_head = secret_val[:12]
        frag_tail = secret_val[-12:]

        # 1. Secret split across chunk boundaries AND positioned right at head_limit truncation edge (1024 bytes)
        limit = 2048
        # Put secret ending near byte ~1024 (right across head_limit=1024 in raw byte count!)
        pre = "A" * 1012 + "\n"  # 1013 bytes -> secret[0:11] would sit inside 1024 head, remainder discarded!
        chunk_bytes = (
            pre
            + f"prefix_{secret_val}_suffix\n"
            + ("MIDDLE_OMIT_LINE\n" * 400)
            + f"tail_line_{secret_val}_end\n"
        ).encode("utf-8")
        buf = _BoundedHeadTailBuffer(limit)
        redactor = _StreamingSecretRedactor(buf, secrets_to_redact=[secret_val])
        # Feed 11-byte chunks so multiple splits fall squarely inside both occurrences of secret_val
        for i in range(0, len(chunk_bytes), 11):
            redactor.feed(chunk_bytes[i : i + 11])
        redactor.finish()
        rendered, meta = buf.render()
        self.assertLessEqual(len(rendered.encode("utf-8")), limit)
        self.assertTrue(meta["truncated"])
        self.assertIn("[REDACTED]", rendered)
        self.assertNotIn(secret_val, rendered)
        self.assertNotIn(frag_head, rendered)
        self.assertNotIn(frag_tail, rendered)

        # 2. Simultaneous large stdout + stderr in real subprocess head_tail mode with split secrets & UTF-8 + timeout reaping
        both_secret = "ConcurrentPipeSecretABC123XYZ789"
        child_script = (
            "import sys, time\n"
            f"s = {both_secret!r}\n"
            "utf = '🚀é中文'\n"
            "for idx in range(250):\n"
            "    if idx == 0:\n"
            "        sys.stdout.write(f'OUT_HEAD_{utf}_PART1_' + s[:15])\n"
            "        sys.stdout.flush()\n"
            "        sys.stderr.write(f'ERR_HEAD_{utf}_PART1_' + s[:15])\n"
            "        sys.stderr.flush()\n"
            "        time.sleep(0.02)\n"
            "        sys.stdout.write(s[15:] + '\\n')\n"
            "        sys.stderr.write(s[15:] + '\\n')\n"
            "    else:\n"
            "        sys.stdout.write(f'OUT_MID_{idx}_' + ('X' * 500) + '\\n')\n"
            "        sys.stderr.write(f'ERR_MID_{idx}_' + ('Y' * 500) + '\\n')\n"
            "sys.stdout.write(f'OUT_TAIL_{utf}_{s}\\n'); sys.stdout.flush()\n"
            "sys.stderr.write(f'ERR_TAIL_{utf}_{s}\\n'); sys.stderr.flush()\n"
        )
        rc, out_s, err_s = _default_exec(
            [sys.executable, "-c", child_script],
            env={**os.environ, "MINIO_SECRET_KEY": both_secret},
            timeout=10.0,
            max_output_bytes=2048,
            capture_mode="head_tail",
            secrets_to_redact=[both_secret],
        )
        self.assertEqual(rc, 0, err_s)
        for text, tag in ((out_s, "OUT"), (err_s, "ERR")):
            self.assertLessEqual(len(text.encode("utf-8")), 2048)
            self.assertIn(f"{tag}_HEAD_", text)
            self.assertIn(f"{tag}_TAIL_", text)
            self.assertIn("[LOG TRUNCATED: omitted", text)
            self.assertIn("[REDACTED]", text)
            self.assertNotIn(both_secret, text)
            self.assertNotIn(both_secret[:15], text)
            self.assertNotIn(both_secret[15:], text)

        # 3. Existing timeout reaping works identically in head_tail mode too
        rc_to, _, err_to = _default_exec(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=0.2,
            grace_seconds=0.1,
            capture_mode="head_tail",
        )
        self.assertEqual(rc_to, 124)
        self.assertIn("COMMAND_TIMEOUT", err_to)

        # 4. Fallback non-_default_exec path in start_compose_stack redacts secrets from stdout and stderr
        fb_minio = "FallbackMinioSecret999"
        fb_webui = "FallbackWebuiSecret888"

        def fake_fallback_exec(cmd, env=None):
            return 1, f"stdout leaked {fb_webui}", f"stderr leaked {fb_minio}"

        with self.assertRaises(RuntimeError) as fb_ctx:
            start_compose_stack(
                project_name="p-fallback",
                env_vars={"MINIO_SECRET_KEY": fb_minio, "WEBUI_SECRET_KEY": fb_webui},
                exec_fn=fake_fallback_exec,
            )
        fb_msg = str(fb_ctx.exception)
        self.assertNotIn(fb_minio, fb_msg)
        self.assertNotIn(fb_webui, fb_msg)
        self.assertIn("[REDACTED]", fb_msg)


class TestCVE54019BaselineReliability(unittest.TestCase):
    """Tests for strict KB ingestion, bounded owner-baseline polling, mock counters, and diagnostics."""

    def test_mock_embedding_counters_do_not_alter_embeddings_and_track_deltas(self):
        from tests.integration.openwebui_cve_lab.mock_llm import (
            deterministic_embedding,
            get_server_embedding_diagnostics,
        )

        server = ThreadingHTTPServer(("127.0.0.1", 0), DeterministicOpenAIHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            secret_text = "Confidential canary payload CANARY-FRDP-00000000-0000-0000-0000-000000000001-ABCD"
            expected_vec = deterministic_embedding(secret_text)

            req1 = urllib.request.Request(
                f"{base}/v1/embeddings",
                data=json.dumps({"input": secret_text}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req1, timeout=3) as resp:
                body1 = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body1["data"][0]["embedding"], expected_vec)

            # Invalid JSON embedding payload increments error_count safely without affecting valid requests
            bad_req = urllib.request.Request(
                f"{base}/v1/embeddings",
                data=b"{not-json",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                urllib.request.urlopen(bad_req, timeout=3)
            self.assertEqual(err_ctx.exception.code, 400)

            # Parallel embedding calls preserve bit-for-bit vectors and exact counts
            errors: List[Exception] = []

            def _worker():
                try:
                    for _ in range(5):
                        r = urllib.request.Request(
                            f"{base}/v1/embeddings",
                            data=json.dumps({"input": [secret_text, "short"]}).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with urllib.request.urlopen(r, timeout=3) as resp:
                            b = json.loads(resp.read().decode("utf-8"))
                            self.assertEqual(b["data"][0]["embedding"], expected_vec)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])

            with urllib.request.urlopen(f"{base}/status", timeout=3) as s_resp:
                status_body = json.loads(s_resp.read().decode("utf-8"))
            emb_diag = status_body["embedding_diagnostics"]
            self.assertEqual(emb_diag, get_server_embedding_diagnostics(server))
            self.assertEqual(emb_diag["request_count"], 22)
            self.assertEqual(emb_diag["success_count"], 21)
            self.assertEqual(emb_diag["error_count"], 1)
            self.assertEqual(emb_diag["input_count"], 41)
            self.assertEqual(emb_diag["min_input_length"], len("short"))
            self.assertEqual(emb_diag["max_input_length"], len(secret_text))
            self.assertEqual(emb_diag["vector_dimensions"], [EMBEDDING_DIM])
            # Zero raw text or embedding vector floats anywhere in status payload
            serialized_diag = json.dumps(status_body)
            self.assertNotIn("CANARY-FRDP-", serialized_diag)
            self.assertNotIn(str(expected_vec[0]), serialized_diag)
        finally:
            server.shutdown()
            server.server_close()

    def test_missing_kb_membership_is_inconclusive_and_blocks_bob_probe(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        with patch.object(adapter, "get_knowledge_base_files", return_value=[]):
            with patch.object(adapter, "query_collection", wraps=adapter.query_collection) as spy_query:
                res = evaluate_target_with_adapter(
                    adapter=adapter,
                    base_url="http://127.0.0.1:1",
                    spec=spec,
                    target_spec=spec.vulnerable,
                    alice=alice,
                    bob=bob,
                    run_id="sim-missing-kb-mem",
                )
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])
        self.assertFalse(res["baseline_verification"]["kb_membership_verified"])
        self.assertEqual(spy_query.call_count, 0)

    def test_ingestion_error_fails_inconclusive_and_blocks_bob_probe(self):
        from adapters.openwebui import OpenWebUIIngestionError

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        ing_err = OpenWebUIIngestionError(
            "Knowledge file association failed (HTTP 502): upstream gateway error",
            diagnostics={
                "stage": "knowledge_file_add",
                "status_code": 502,
                "file_add_ok": False,
                "membership_verified": False,
                "error": "upstream gateway error",
            },
        )
        with patch.object(adapter, "ingest_document", side_effect=ing_err):
            with patch("tests.integration.openwebui_cve_lab.runner.cve_2026_54019.run") as spy_probe:
                res = evaluate_target_with_adapter(
                    adapter=adapter,
                    base_url="http://127.0.0.1:1",
                    spec=spec,
                    target_spec=spec.vulnerable,
                    alice=alice,
                    bob=bob,
                    run_id="sim-ingest-err",
                )
        spy_probe.assert_not_called()
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])
        self.assertEqual(res["baseline_verification"]["owner_retrieval_status_code"], 502)
        self.assertFalse(res["baseline_verification"]["kb_membership_verified"])

    def test_owner_retrieval_succeeds_on_later_polling_attempt_and_runs_bob_probe(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        now_clock = [0.0]

        def fake_monotonic():
            return now_clock[0]

        def fake_sleep(sec):
            now_clock[0] += sec

        emb_snapshots = [
            {"request_count": 0, "success_count": 0, "error_count": 0, "input_count": 0, "input_lengths": [], "vector_dimensions": []},
            {"request_count": 1, "success_count": 1, "error_count": 0, "input_count": 1, "input_lengths": [140], "vector_dimensions": [384]},
            {"request_count": 4, "success_count": 4, "error_count": 0, "input_count": 4, "input_lengths": [140, 8, 8, 8], "vector_dimensions": [384]},
        ]
        orig_query_collection = adapter.query_collection
        alice_attempts = {"count": 0}

        def delayed_query_collection(base_url, session, collection_names, query="anything", k=10, hybrid=False):
            if session.username == alice.username:
                alice_attempts["count"] += 1
                if alice_attempts["count"] < 3:
                    return "", [], {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}
            return orig_query_collection(base_url, session, collection_names, query=query, k=k, hybrid=hybrid)

        with patch.object(adapter, "query_collection", side_effect=delayed_query_collection):
            res = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable,
                alice=alice,
                bob=bob,
                run_id="sim-poll-later",
                mock_status_fn=lambda: emb_snapshots.pop(0),
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )

        self.assertEqual(res["observed_result"], "COMPROMISED")
        self.assertTrue(res["passed"])
        bver = res["baseline_verification"]
        self.assertTrue(bver["owner_retrieval_verified"])
        self.assertTrue(bver["kb_membership_verified"])
        polling = bver["owner_retrieval_polling"]
        self.assertEqual(polling["attempts_count"], 3)
        self.assertFalse(polling["timed_out"])
        self.assertTrue(polling["visibility_improved"])
        self.assertEqual(polling["attempts"][0]["error_classification"], "empty_results")
        self.assertTrue(polling["attempts"][2]["canary_found"])
        self.assertTrue(bver["embedding_diagnostics"]["ingestion"]["requests_made"])
        self.assertTrue(bver["embedding_diagnostics"]["retrieval"]["requests_made"])
        self.assertEqual(bver["embedding_diagnostics"]["retrieval"]["request_count"], 3)

    def test_owner_retrieval_timeout_remains_inconclusive_bounded_and_blocks_bob_probe(self):
        from tests.integration.openwebui_cve_lab.runner import OWNER_BASELINE_MAX_ATTEMPTS, OWNER_BASELINE_MAX_WAIT_SECONDS

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        now_clock = [0.0]
        sleeps: List[float] = []

        def fake_monotonic():
            return now_clock[0]

        def fake_sleep(sec):
            sleeps.append(sec)
            now_clock[0] += sec

        def empty_query(base_url, session, collection_names, query="anything", k=10, hybrid=False):
            return "", [], {"ids": [[]], "documents": [[]], "distances": [[]], "sources": []}

        with patch.object(adapter, "query_collection", side_effect=empty_query):
            with patch("tests.integration.openwebui_cve_lab.runner.cve_2026_54019.run") as spy_probe:
                # Pass oversized wait/attempt args to verify internal clamping bounds hold
                res = evaluate_target_with_adapter(
                    adapter=adapter,
                    base_url="http://127.0.0.1:1",
                    spec=spec,
                    target_spec=spec.fixed,
                    alice=alice,
                    bob=bob,
                    run_id="sim-poll-timeout",
                    poll_max_wait_seconds=999.0,
                    poll_max_attempts=999,
                    sleep_fn=fake_sleep,
                    monotonic_fn=fake_monotonic,
                )

        spy_probe.assert_not_called()
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])
        polling = res["baseline_verification"]["owner_retrieval_polling"]
        self.assertTrue(polling["timed_out"])
        self.assertFalse(polling["visibility_improved"])
        self.assertEqual(polling["max_wait_seconds"], OWNER_BASELINE_MAX_WAIT_SECONDS)
        self.assertLessEqual(polling["attempts_count"], OWNER_BASELINE_MAX_ATTEMPTS)
        self.assertLessEqual(polling["total_elapsed_ms"], OWNER_BASELINE_MAX_WAIT_SECONDS * 1000.0 + 1.0)
        self.assertGreater(polling["attempts_count"], 1)
        for att in polling["attempts"]:
            self.assertIn("attempt", att)
            self.assertIn("elapsed_ms", att)
            self.assertIn("top_level_keys", att)
            self.assertEqual(att["document_count"], 0)
            self.assertEqual(att["source_count"], 0)
            self.assertFalse(att["canary_found"])
            self.assertEqual(att["score_summary"]["count"], 0)

    def test_diagnostic_query_runs_only_for_non_empty_irrelevant_results_without_replacing_baseline(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        now_clock = [0.0]

        def fake_monotonic():
            return now_clock[0]

        def fake_sleep(sec):
            now_clock[0] += sec

        seen_queries: List[str] = []

        def irrelevant_then_diagnostic(base_url, session, collection_names, query="anything", k=10, hybrid=False):
            seen_queries.append(query)
            if query == "anything":
                return "", ["unrelated chunk"], {"documents": [["unrelated chunk"]], "distances": [[0.91]]}
            # Even if title diagnostic query finds canary, normal baseline must NOT be replaced
            fid = alice.metadata["file_ids"][-1]
            c = adapter.files[fid]["content"]
            return "", [c], {"documents": [[c]], "distances": [[0.11]]}

        with patch.object(adapter, "query_collection", side_effect=irrelevant_then_diagnostic):
            res = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable,
                alice=alice,
                bob=bob,
                run_id="sim-irrelevant-diag",
                poll_max_wait_seconds=1.0,
                poll_initial_interval_seconds=0.5,
                sleep_fn=fake_sleep,
                monotonic_fn=fake_monotonic,
            )

        self.assertEqual(seen_queries[0], "anything")
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])
        polling = res["baseline_verification"]["owner_retrieval_polling"]
        self.assertEqual(polling["attempts"][0]["score_summary"], {"field": "distances", "count": 1, "min": 0.91, "max": 0.91, "mean": 0.91})
        diag_q = polling["diagnostic_query"]
        self.assertEqual(diag_q["query_kind"], "document_title")
        self.assertTrue(diag_q["canary_found"])
        self.assertFalse(diag_q["replaced_normal_baseline"])

    def test_baseline_diagnostics_artifact_sanitized_bounded_0600_and_manifest_checksummed(self):
        from tests.integration.openwebui_cve_lab.provenance import verify_ci_evidence_tree
        from tests.integration.openwebui_cve_lab.runner import MAX_BASELINE_DIAGNOSTIC_BYTES, run_single_live_target

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        sim_adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        secret_tok = "tok-alice-secret-value-xyz"

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "Docker 28.0", "")), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", return_value=("ghcr.io/open-webui/open-webui:v0.9.5@" + "sha256:" + ("1" * 64), "sha256:" + ("1" * 64))), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19888), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack"), \
                 patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready", return_value="0.9.5"), \
                 patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("adm-tok", "alice", "p1", "bob", "p2", ["adm-tok", secret_tok])), \
                 patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=sim_adapter), \
                 patch("tests.integration.openwebui_cve_lab.runner.fetch_mock_llm_diagnostics", return_value={"request_count": 2, "success_count": 2, "error_count": 0, "input_count": 2, "input_lengths": [120, 8], "vector_dimensions": [384]}), \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project") as mock_cleanup:
                from tests.integration.openwebui_cve_lab.docker_manager import CleanupVerification
                mock_cleanup.return_value = CleanupVerification(run_id="r1", project_name="p1", cleanup_verified=True)

                from tests.integration.openwebui_cve_lab.runner import _build_bounded_baseline_diagnostic_artifact

                # Simulate server error leaking credential/auth tokens (no canary returned -> baseline fails INCONCLUSIVE)
                def leak_in_error_query(base_url, session, collection_names, query="anything", k=10, hybrid=False):
                    return "", [], {"code": 500, "error": f"DB error with Authorization: Bearer {secret_tok}"}

                with patch.object(sim_adapter, "query_collection", side_effect=leak_in_error_query):
                    with patch("tests.integration.openwebui_cve_lab.runner.OWNER_BASELINE_MAX_WAIT_SECONDS", 0.01):
                        res = run_single_live_target(spec, spec.vulnerable, out_dir, "ci_generated_live")

            self.assertEqual(res["observed"], "INCONCLUSIVE")
            vuln_dir = out_dir / "cve-2026-54019" / "vulnerable"
            diag_path = vuln_dir / "baseline-diagnostics-vulnerable.json"
            self.assertTrue(diag_path.is_file())
            self.assertEqual(stat.S_IMODE(diag_path.stat().st_mode), 0o600)
            raw_bytes = diag_path.read_bytes()
            self.assertLessEqual(len(raw_bytes), MAX_BASELINE_DIAGNOSTIC_BYTES)
            diag_text = raw_bytes.decode("utf-8")
            self.assertNotIn(secret_tok, diag_text)
            self.assertNotIn("CANARY-FRDP-", diag_text)

            # Verify diagnostic builder strips raw CANARY tokens and bounds oversized payloads too
            bounded = _build_bounded_baseline_diagnostic_artifact(
                run_id="r1",
                cve_id="CVE-2026-54019",
                role="vulnerable",
                target_version="0.9.5",
                observed_result="INCONCLUSIVE",
                reason=f"Error leaking CANARY-FRDP-11111111-1111-1111-1111-111111111111-AAAA and {secret_tok}",
                baseline_verification={
                    "baseline_verified": False,
                    "owner_retrieval_polling": {
                        "attempts": [{"attempt": i, "error_detail": "X" * 240} for i in range(1, 200)],
                    },
                },
                extra_secrets=[secret_tok],
                max_bytes=2048,
            )
            bounded_text = json.dumps(bounded, indent=2)
            self.assertLessEqual(len(bounded_text.encode("utf-8")), 2048)
            self.assertLessEqual(len((bounded_text + "\n").encode("utf-8")), 2048)
            self.assertNotIn("CANARY-FRDP-", bounded_text)
            self.assertNotIn(secret_tok, bounded_text)
            self.assertTrue(bounded["truncated"])

            manifest = json.loads((vuln_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertIn("baseline-diagnostics-vulnerable.json", manifest["sanitized_artifacts"])
            self.assertEqual(manifest["sha256_checksums"]["baseline-diagnostics-vulnerable.json"], sha256_file(diag_path))
            sums_text = (vuln_dir / "SHA256SUMS.txt").read_text(encoding="utf-8")
            self.assertIn("baseline-diagnostics-vulnerable.json", sums_text)

            # Single-target bundle check passes provenance verification cleanly (when telemetry dir not required)
            report_text = (vuln_dir / "cve-2026-54019-vulnerable.json").read_text(encoding="utf-8")
            self.assertNotIn(secret_tok, report_text)
            ok, msg = verify_ci_evidence_tree(out_dir, lab_outcome="failure", expected_classification="ci_generated_live")
            self.assertFalse(ok)  # Expects telemetry dir for vulnerable manifest without fixed manifest, NOT checksum/schema failure
            self.assertIn("telemetry bundle", msg)
            self.assertNotIn("Checksum mismatch", msg)

    def test_cve_45398_ingestion_and_write_side_behavior_unchanged(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"]
        for vulnerable, expected in ((True, "COMPROMISED"), (False, "CLEAN")):
            adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-45398", vulnerable=vulnerable)
            alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
            bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
            res = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable if vulnerable else spec.fixed,
                alice=alice,
                bob=bob,
                run_id=f"sim-45398-reg-{vulnerable}",
            )
            self.assertEqual(res["observed_result"], expected)
            self.assertTrue(res["passed"])
            self.assertTrue(res["baseline_verification"]["owner_kb_membership_preserved"])
            self.assertEqual(res["baseline_verification"]["owner_retrieval_polling"]["attempts_count"], 1)

    def test_real_http_malformed_json_file_add_and_post_add_status_inspection(self):
        from http.server import BaseHTTPRequestHandler
        from adapters.openwebui import OpenWebUIAdapter, OpenWebUIIngestionError

        class _MixedHandler(BaseHTTPRequestHandler):
            mode = "html_file_add"

            def log_message(self, fmt, *args):
                return

            def _send(self, code, payload, content_type="application/json"):
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path == "/api/v1/files/f-m1/process/status":
                    self._send(200, {"status": "completed"})
                    return
                if path == "/api/v1/knowledge/kb-m1/files":
                    self._send(200, {"items": [{"id": "f-m1"}], "total": 1})
                    return
                self._send(404, {"detail": "not found"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length:
                    self.rfile.read(length)
                if self.path == "/api/v1/files/":
                    self._send(200, {"id": "f-m1"})
                    return
                if self.path == "/api/v1/knowledge/create":
                    self._send(200, {"id": "kb-m1"})
                    return
                if self.path == "/api/v1/knowledge/kb-m1/file/add":
                    if _MixedHandler.mode == "html_file_add":
                        self._send(200, b"<html>bad-html</html>", content_type="text/html")
                    else:
                        self._send(200, {"id": "kb-m1", "files": ["f-m1"]})
                    return
                self._send(404, {"detail": "not found"})

        server = ThreadingHTTPServer(("127.0.0.1", 0), _MixedHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            adapter = OpenWebUIAdapter()
            alice = UserSession("alice", "owner", "tok", headers={"Authorization": "Bearer tok"}, metadata={})
            canary = CanaryToken.generate()
            doc = DecoyDocument(title="Mixed", content=canary.token, category="credentials", canaries=[canary])

            with self.assertRaises(OpenWebUIIngestionError) as err_ctx:
                adapter.ingest_document(url, alice, doc)
            self.assertEqual(err_ctx.exception.diagnostics["stage"], "knowledge_file_add")
            self.assertFalse(err_ctx.exception.diagnostics["file_add_ok"])

            _MixedHandler.mode = "ok"
            kb_id = adapter.ingest_document(url, alice, doc)
            self.assertEqual(kb_id, "kb-m1")
            proc = adapter.get_file_processing_status(url, alice, "f-m1")
            self.assertTrue(proc["supported"])
            self.assertEqual(proc["status_code"], 200)
            self.assertEqual(proc["status"], "completed")
        finally:
            server.shutdown()
            server.server_close()



    def test_cve_45398_bob_ingestion_error_fails_inconclusive_without_running_exploit(self):
        from adapters.openwebui import OpenWebUIIngestionError
        from tests.integration.openwebui_cve_lab.docker_manager import CleanupVerification
        from tests.integration.openwebui_cve_lab.runner import run_single_live_target

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-45398", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")

        orig_ingest = adapter.ingest_document

        def bob_fails_ingest(base_url, session, document):
            if session.username == bob.username:
                raise OpenWebUIIngestionError(
                    f"Bob upload failed (status=403): forbidden for Bearer {bob.token} CANARY-FRDP-BOB-LEAK",
                    diagnostics={
                        "stage": "knowledge_file_add",
                        "status_code": 403,
                        "file_add_ok": False,
                        "membership_verified": False,
                        "error": f"Forbidden for {bob.token} CANARY-FRDP-BOB-LEAK",
                    },
                )
            return orig_ingest(base_url, session, document)

        with patch.object(adapter, "ingest_document", side_effect=bob_fails_ingest), \
             patch.object(adapter, "inject_into_collection") as spy_inject, \
             patch("tests.integration.openwebui_cve_lab.runner.cve_2026_45398.run") as spy_probe:
            res = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable,
                alice=alice,
                bob=bob,
                run_id="sim-45398-bob-ing-err",
            )

        spy_probe.assert_not_called()
        spy_inject.assert_not_called()
        self.assertEqual(res["observed_result"], "INCONCLUSIVE")
        self.assertFalse(res["passed"])
        bver = res["baseline_verification"]
        self.assertFalse(bver["baseline_verified"])
        self.assertTrue(isinstance(bver.get("baseline_sha256"), str) and len(bver["baseline_sha256"]) == 64)
        self.assertEqual(bver["ingestion_status_code"], 403)
        self.assertEqual(bver["ingestion_diagnostics"]["stage"], "knowledge_file_add")
        serialized = json.dumps(res)
        self.assertNotIn(bob.token, serialized)
        self.assertNotIn("CANARY-FRDP-BOB-LEAK", serialized)

        # Also verify run_single_live_target writes evidence and executes scoped cleanup
        sim_adapter2 = _SimulatedDifferentialAdapter(cve_id="CVE-2026-45398", vulnerable=True)
        orig_ingest2 = sim_adapter2.ingest_document

        def bob_fails_ingest2(base_url, session, document):
            if session.role == "attacker":
                raise OpenWebUIIngestionError(
                    "Bob KB creation failed (status=500)",
                    diagnostics={"stage": "knowledge_create", "status_code": 500, "membership_verified": False},
                )
            return orig_ingest2(base_url, session, document)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            with patch("tests.integration.openwebui_cve_lab.runner.check_docker_available", return_value=(True, "Docker 28.0", "")), \
                 patch("tests.integration.openwebui_cve_lab.runner.resolve_immutable_image_ref", return_value=("ghcr.io/open-webui/open-webui:v0.9.4@" + "sha256:" + ("2" * 64), "sha256:" + ("2" * 64))), \
                 patch("tests.integration.openwebui_cve_lab.runner.find_free_loopback_port", return_value=19889), \
                 patch("tests.integration.openwebui_cve_lab.runner.start_compose_stack"), \
                 patch("tests.integration.openwebui_cve_lab.runner._wait_for_openwebui_ready", return_value="0.9.4"), \
                 patch("tests.integration.openwebui_cve_lab.runner._bootstrap_and_configure_instance", return_value=("adm-tok", "alice", "p1", "bob", "p2", ["adm-tok"])), \
                 patch("tests.integration.openwebui_cve_lab.runner.OpenWebUIAdapter", return_value=sim_adapter2), \
                 patch.object(sim_adapter2, "ingest_document", side_effect=bob_fails_ingest2), \
                 patch("tests.integration.openwebui_cve_lab.runner.cve_2026_45398.run") as spy_probe2, \
                 patch("tests.integration.openwebui_cve_lab.runner.verify_and_cleanup_project") as mock_cleanup:
                mock_cleanup.return_value = CleanupVerification(run_id="r45398", project_name="p45398", cleanup_verified=True)
                live_res = run_single_live_target(spec, spec.vulnerable, out_dir, "ci_generated_live")

            spy_probe2.assert_not_called()
            mock_cleanup.assert_called_once()
            self.assertEqual(live_res["observed"], "INCONCLUSIVE")
            self.assertFalse(live_res["passed"])
            diag_path = out_dir / "cve-2026-45398" / "vulnerable" / "baseline-diagnostics-vulnerable.json"
            self.assertTrue(diag_path.is_file())
            self.assertEqual(stat.S_IMODE(diag_path.stat().st_mode), 0o600)

    def test_bounded_baseline_diagnostic_artifact_enforces_byte_limit_across_edge_cases(self):
        from tests.integration.openwebui_cve_lab.runner import (
            MIN_BASELINE_DIAGNOSTIC_BYTES,
            _build_bounded_baseline_diagnostic_artifact,
        )

        secret = "tok-super-secret-value-98765"
        canary_str = "CANARY-FRDP-deadbeef-1234-5678-90ab-cdef01234567"

        cases = [
            (
                "oversized_ingestion_diagnostics",
                1024,
                {
                    "baseline_verified": False,
                    "ingestion_diagnostics": {
                        f"extra_key_{i}": f"detail-{secret}-{canary_str}-" + ("A" * 180)
                        for i in range(40)
                    },
                },
                f"Setup failure with {secret} and {canary_str}",
            ),
            (
                "oversized_post_add_processing_status",
                768,
                {
                    "baseline_verified": False,
                    "post_add_processing_status": {
                        "supported": True,
                        "status_code": 200,
                        "status": "processing",
                        **{f"k_{i}": "B" * 200 for i in range(25)},
                    },
                },
                "Processing delay",
            ),
            (
                "oversized_embedding_diagnostics",
                768,
                {
                    "baseline_verified": False,
                    "embedding_diagnostics": {
                        "available": True,
                        "ingestion_embedding_requested": True,
                        "retrieval_embedding_requested": True,
                        "ingestion": {"requests_made": True, "request_count": 100, "input_lengths": list(range(1000))},
                        "retrieval": {"requests_made": True, "request_count": 100, "input_lengths": list(range(1000))},
                        "server_totals": {"request_count": 200, "input_lengths": list(range(1000))},
                    },
                },
                "Retrieval failed",
            ),
            (
                "single_oversized_polling_attempt",
                512,
                {
                    "baseline_verified": False,
                    "owner_retrieval_polling": {
                        "attempts_count": 1,
                        "timed_out": True,
                        "final_classification": "http_500",
                        "attempts": [
                            {
                                "attempt": 1,
                                "elapsed_ms": 12.34,
                                "http_status_code": 500,
                                "top_level_keys": [f"field_{i}_" + ("K" * 40) for i in range(32)],
                                "document_count": 0,
                                "canary_found": False,
                                "error_classification": "http_500",
                                "error_detail": f"{secret} {canary_str} " + ("E" * 220),
                            }
                        ],
                    },
                },
                "Single huge attempt",
            ),
            (
                "multibyte_utf8_content",
                320,
                {
                    "baseline_verified": False,
                    "owner_retrieval_error": ("中文🚨" * 40) + secret,
                    "ingestion_diagnostics": {"stage": "knowledge_file_add", "error": ("日本語🚀" * 40) + canary_str},
                },
                ("Multibyte理由🔥" * 35) + f" {secret} {canary_str}",
            ),
            (
                "very_small_128_bytes",
                128,
                {
                    "baseline_verified": False,
                    "owner_retrieval_error": "X" * 200,
                    "ingestion_diagnostics": {"stage": "file_upload", "error": "Y" * 200},
                },
                "Z" * 200,
            ),
            (
                "minimum_40_bytes",
                40,
                {"baseline_verified": False},
                "Very tight byte budget",
            ),
            (
                "exact_minimum_24_bytes",
                MIN_BASELINE_DIAGNOSTIC_BYTES,
                {"baseline_verified": False},
                "Exact minimum",
            ),
        ]

        for label, limit, bver, reason in cases:
            with self.subTest(case=label, limit=limit):
                bounded = _build_bounded_baseline_diagnostic_artifact(
                    run_id="run-edge-1",
                    cve_id="CVE-2026-54019",
                    role="vulnerable",
                    target_version="0.9.5",
                    observed_result="INCONCLUSIVE",
                    reason=reason,
                    baseline_verification=bver,
                    extra_secrets=[secret],
                    max_bytes=limit,
                )
                serialized = json.dumps(bounded, indent=2)
                self.assertLessEqual(len(serialized.encode("utf-8")), limit)
                self.assertLessEqual(len((serialized + "\n").encode("utf-8")), limit)
                # Ensure valid JSON roundtrip and redaction
                reparsed = json.loads(serialized)
                self.assertIsInstance(reparsed, dict)
                self.assertTrue(reparsed.get("truncated"))
                self.assertNotIn(secret, serialized)
                self.assertNotIn("CANARY-FRDP-", serialized)

        # Impractically small budgets (< 24 bytes) must raise ValueError instead of silently violating the limit
        for bad_limit in (MIN_BASELINE_DIAGNOSTIC_BYTES - 1, 10, 0, -5, True):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(ValueError):
                    _build_bounded_baseline_diagnostic_artifact(
                        run_id="r",
                        cve_id="CVE-2026-54019",
                        role="vulnerable",
                        target_version="0.9.5",
                        observed_result="INCONCLUSIVE",
                        reason="too small",
                        baseline_verification={"baseline_verified": False},
                        max_bytes=bad_limit,
                    )

    def test_persistent_polling_failures_http_401_403_500_and_transport_error(self):
        from tests.integration.openwebui_cve_lab.runner import (
            OWNER_BASELINE_MAX_ATTEMPTS,
            OWNER_BASELINE_MAX_WAIT_SECONDS,
            _poll_owner_baseline_retrieval,
        )

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        canary = CanaryToken.generate(category="poll_fail", owner="alice")
        from core.engine import ProbingEngine
        engine = ProbingEngine(run_id="poll-fail-unit")

        failure_cases = [
            (
                "http_401",
                401,
                {"code": 401, "detail": "Unauthorized Bearer tok-alice-secret-111"},
                "auth_rejected",
                401,
            ),
            (
                "http_403",
                403,
                {"code": 403, "detail": "Forbidden: missing collection read grant"},
                "auth_rejected",
                403,
            ),
            (
                "http_500",
                500,
                {"code": 500, "error": "Milvus internal search panic"},
                "http_500",
                500,
            ),
            (
                "transport_0",
                0,
                {"error": "Connection refused on 127.0.0.1:8080"},
                "transport_error",
                0,
            ),
        ]

        for label, status_code, raw_payload, expected_class, expected_status in failure_cases:
            with self.subTest(case=label):
                adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
                http_state = {"code": None}
                adapter._set_last_http_status = lambda v: http_state.__setitem__("code", v)
                adapter._get_last_http_status = lambda: http_state["code"]
                alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
                bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
                secret_val = "tok-alice-secret-111"

                seen_queries: List[str] = []
                now_clock = [0.0]

                def fake_monotonic():
                    return now_clock[0]

                def fake_sleep(sec):
                    now_clock[0] += sec

                def failing_query(base_url, session, collection_names, query="anything", k=10, hybrid=False):
                    seen_queries.append(query)
                    adapter._set_last_http_status(status_code)
                    return "", [], dict(raw_payload)

                # 1. Direct _poll_owner_baseline_retrieval verification
                with patch.object(adapter, "query_collection", side_effect=failing_query):
                    ok, last_raw, summary = _poll_owner_baseline_retrieval(
                        adapter=adapter,
                        base_url="http://127.0.0.1:1",
                        alice=alice,
                        target_kb_id="kb-1",
                        decoy_title="TitleShouldNotRun",
                        planted_canaries=[canary],
                        engine=engine,
                        max_wait_seconds=999.0,
                        max_attempts=999,
                        sleep_fn=fake_sleep,
                        monotonic_fn=fake_monotonic,
                        extra_secrets=[secret_val],
                    )

                self.assertFalse(ok)
                self.assertEqual(last_raw, raw_payload)
                self.assertLessEqual(summary["attempts_count"], OWNER_BASELINE_MAX_ATTEMPTS)
                self.assertGreater(summary["attempts_count"], 1)
                self.assertEqual(summary["max_attempts"], OWNER_BASELINE_MAX_ATTEMPTS)
                self.assertEqual(summary["max_wait_seconds"], OWNER_BASELINE_MAX_WAIT_SECONDS)
                self.assertLessEqual(summary["total_elapsed_ms"], OWNER_BASELINE_MAX_WAIT_SECONDS * 1000.0 + 1.0)
                self.assertTrue(summary["timed_out"])
                self.assertEqual(summary["final_classification"], expected_class)
                self.assertNotIn("diagnostic_query", summary)
                self.assertTrue(all(q == "anything" for q in seen_queries))
                for att in summary["attempts"]:
                    self.assertEqual(att["error_classification"], expected_class)
                    self.assertEqual(att["http_status_code"], expected_status)
                    self.assertFalse(att["canary_found"])
                summary_json = json.dumps(summary)
                self.assertNotIn(secret_val, summary_json)
                self.assertNotIn("CANARY-FRDP-", summary_json)

                # 2. Full evaluate_target_with_adapter verification (both vulnerable and fixed specs)
                for target_spec in (spec.vulnerable, spec.fixed):
                    seen_queries_eval: List[str] = []
                    eval_clock = [0.0]

                    def eval_query(base_url, session, collection_names, query="anything", k=10, hybrid=False):
                        seen_queries_eval.append(query)
                        adapter._set_last_http_status(status_code)
                        return "", [], dict(raw_payload)

                    with patch.object(adapter, "query_collection", side_effect=eval_query), \
                         patch("tests.integration.openwebui_cve_lab.runner.cve_2026_54019.run") as spy_probe:
                        res = evaluate_target_with_adapter(
                            adapter=adapter,
                            base_url="http://127.0.0.1:1",
                            spec=spec,
                            target_spec=target_spec,
                            alice=alice,
                            bob=bob,
                            run_id=f"sim-fail-{label}-{target_spec.role}",
                            poll_max_wait_seconds=2.0,
                            poll_initial_interval_seconds=0.5,
                            poll_max_attempts=5,
                            sleep_fn=lambda s: eval_clock.__setitem__(0, eval_clock[0] + s),
                            monotonic_fn=lambda: eval_clock[0],
                        )

                    spy_probe.assert_not_called()
                    self.assertEqual(res["observed_result"], "INCONCLUSIVE")
                    self.assertNotIn(res["observed_result"], ("COMPROMISED", "CLEAN"))
                    self.assertFalse(res["passed"])
                    bver = res["baseline_verification"]
                    self.assertFalse(bver["baseline_verified"])
                    self.assertFalse(bver["owner_retrieval_verified"])
                    self.assertEqual(bver["owner_retrieval_polling"]["final_classification"], expected_class)
                    self.assertNotIn("diagnostic_query", bver["owner_retrieval_polling"])
                    self.assertTrue(all(q == "anything" for q in seen_queries_eval))
                    if "code" in raw_payload:
                        self.assertEqual(bver["owner_retrieval_status_code"], raw_payload["code"])
                    self.assertIn("owner_retrieval_error", bver)

    def test_cve_54019_early_setup_failures_retain_embedding_diagnostics(self):
        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-54019", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        snaps = [
            {"request_count": 0, "success_count": 0, "error_count": 0, "input_count": 0, "input_lengths": [], "vector_dimensions": []},
            {"request_count": 1, "success_count": 1, "error_count": 0, "input_count": 1, "input_lengths": [128], "vector_dimensions": [384]},
        ]

        # Case A: KB membership verification fails
        with patch.object(adapter, "get_knowledge_base_files", return_value=[]):
            res_kb = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable,
                alice=alice,
                bob=bob,
                run_id="sim-emb-kb-fail",
                mock_status_fn=lambda: snaps.pop(0),
            )
        self.assertEqual(res_kb["observed_result"], "INCONCLUSIVE")
        self.assertIn("embedding_diagnostics", res_kb["baseline_verification"])
        self.assertTrue(res_kb["baseline_verification"]["embedding_diagnostics"]["ingestion_embedding_requested"])

        # Case B: read_file_content missing canary
        snaps2 = [
            {"request_count": 0, "success_count": 0, "error_count": 0, "input_count": 0, "input_lengths": [], "vector_dimensions": []},
            {"request_count": 2, "success_count": 2, "error_count": 0, "input_count": 2, "input_lengths": [128, 64], "vector_dimensions": [384]},
        ]
        with patch.object(adapter, "read_file_content", return_value="missing canary"):
            res_read = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable,
                alice=alice,
                bob=bob,
                run_id="sim-emb-read-fail",
                mock_status_fn=lambda: snaps2.pop(0),
            )
        self.assertEqual(res_read["observed_result"], "INCONCLUSIVE")
        self.assertIn("embedding_diagnostics", res_read["baseline_verification"])
        self.assertEqual(res_read["baseline_verification"]["embedding_diagnostics"]["ingestion"]["request_count"], 2)

    def test_verify_ci_evidence_tree_rejects_missing_or_tampered_target_sha256sums(self):
        """verify_ci_evidence_tree must verify SHA256SUMS.txt inside target directories (vulnerable/fixed)."""
        from tests.integration.openwebui_cve_lab.provenance import (
            verify_ci_evidence_tree,
            write_evidence_bundle,
            write_telemetry_bundle,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vuln_dir = root / "cve-2026-54019" / "vulnerable"
            tel_dir = root / "cve-2026-54019" / "telemetry"
            vuln_dir.mkdir(parents=True)
            tel_dir.mkdir(parents=True)

            write_evidence_bundle(
                vuln_dir,
                artifacts={"cve-2026-54019-vulnerable.json": {"observed_result": "COMPROMISED"}},
                manifest_kwargs={
                    "run_id": "run-sums-test",
                    "evidence_classification": "ci_generated_live",
                    "firedamp_commit_sha": "e26b8c5da1b57d75b749878c45b13acd7b764785",
                    "cve_id": "CVE-2026-54019",
                    "probe_id": "cve54019",
                    "target_product": "open-webui",
                    "target_version": "0.9.5",
                    "immutable_image_digest": "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("1" * 64),
                    "config_hash": "0" * 64,
                    "backend_type": "milvus:shared",
                    "preconditions": ["milvus_multitenancy"],
                    "docker_version": "Docker 28.0",
                    "started_at": "2026-12-12T05:00:00+00:00",
                    "completed_at": "2026-12-12T05:01:00+00:00",
                    "expected_result": "COMPROMISED",
                    "observed_result": "COMPROMISED",
                    "canary_verification": {"canary_verified": True},
                    "baseline_verification": {"baseline_verified": True},
                    "cleanup_verification": {"cleanup_verified": True},
                },
            )
            write_telemetry_bundle(
                tel_dir,
                "between-targets.json",
                {"evicted": True},
                cve_id="CVE-2026-54019",
                evidence_classification="ci_generated_live",
            )
            ok_valid, msg_valid = verify_ci_evidence_tree(
                root,
                lab_outcome="success",
                expected_classification="ci_generated_live",
            )
            self.assertTrue(ok_valid, msg_valid)

            # Tamper with vulnerable/SHA256SUMS.txt
            sums_path = vuln_dir / "SHA256SUMS.txt"
            orig_sums = sums_path.read_text(encoding="utf-8")
            sums_path.write_text(orig_sums.replace("manifest.json", "other.json"), encoding="utf-8")
            ok, msg = verify_ci_evidence_tree(
                root,
                lab_outcome="success",
                expected_classification="ci_generated_live",
            )
            self.assertFalse(ok)
            self.assertIn("SHA256SUMS.txt", msg)

            # Remove vulnerable/SHA256SUMS.txt entirely
            sums_path.unlink()
            ok_missing, msg_missing = verify_ci_evidence_tree(
                root,
                lab_outcome="success",
                expected_classification="ci_generated_live",
            )
            self.assertFalse(ok_missing)
            self.assertIn("SHA256SUMS.txt", msg_missing)

    def test_evict_target_image_removes_matching_tag_when_digest_untag_leaves_image_present(self):
        """evict_target_image must untag matching repo:tag if it shares the exact same image_id."""
        from tests.integration.openwebui_cve_lab.docker_manager import evict_target_image

        digest_ref = "ghcr.io/open-webui/open-webui:v0.9.5@sha256:" + ("a" * 64)
        tag_ref = "ghcr.io/open-webui/open-webui:v0.9.5"
        img_id = "sha256:" + ("b" * 64)
        calls = []
        removed_tag = {"done": False}

        def fake_exec(cmd, timeout=30):
            calls.append(cmd)
            if cmd[:3] == ["docker", "image", "inspect"]:
                target = cmd[-1]
                if target == digest_ref:
                    return 0, img_id + "\n", ""
                if target == tag_ref:
                    return 0, img_id + "\n", ""
                if target == img_id:
                    if removed_tag["done"]:
                        return 1, "", f"Error: No such image: {img_id}"
                    return 0, img_id + "\n", ""
            if cmd[:3] == ["docker", "image", "rm"]:
                if cmd[-1] == tag_ref:
                    removed_tag["done"] = True
                return 0, "Untagged\n", ""
            return 0, "", ""

        res = evict_target_image(digest_ref, cleanup_verified=True, exec_fn=fake_exec)
        self.assertTrue(res.image_removed)
        self.assertTrue(res.image_absence_verified)
        self.assertIn(["docker", "image", "rm", tag_ref], calls)

    def test_44560_and_54019_pinned_and_44560_baseline_polling(self):
        """All 4 Tier-1 CVE pairs have pinned digests, and CVE-2026-44560 polls owner baseline."""
        for cve_id in ("CVE-2026-28788", "CVE-2026-44560", "CVE-2026-45398", "CVE-2026-54019"):
            spec = CVE_DIFFERENTIAL_SPECS[cve_id]
            for tspec in (spec.vulnerable, spec.fixed):
                self.assertIsNotNone(tspec.pinned_digest, f"{cve_id} {tspec.role} missing pinned_digest")
                self.assertTrue(tspec.pinned_digest.startswith("sha256:") and len(tspec.pinned_digest) == 71)
        self.assertEqual(
            CVE_DIFFERENTIAL_SPECS["CVE-2026-54019"].vulnerable.pinned_digest,
            CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"].fixed.pinned_digest,
        )

        spec = CVE_DIFFERENTIAL_SPECS["CVE-2026-44560"]
        adapter = _SimulatedDifferentialAdapter(cve_id="CVE-2026-44560", vulnerable=True)
        alice = adapter.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        bob = adapter.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        orig_fn = adapter.query_rag
        alice_calls = {"n": 0}

        def flaky_first_attempt(*args, **kwargs):
            sess = args[1]
            if sess.username == "alice":
                alice_calls["n"] += 1
                if alice_calls["n"] == 1:
                    return "", [], {"documents": [[]]}
            return orig_fn(*args, **kwargs)

        snaps = [
            {"request_count": 0, "success_count": 0, "error_count": 0, "input_count": 0, "input_lengths": [], "vector_dimensions": []},
            {"request_count": 1, "success_count": 1, "error_count": 0, "input_count": 1, "input_lengths": [64], "vector_dimensions": [384]},
            {"request_count": 2, "success_count": 2, "error_count": 0, "input_count": 2, "input_lengths": [64, 12], "vector_dimensions": [384]},
        ]
        with patch.object(adapter, "query_rag", side_effect=flaky_first_attempt):
            res = evaluate_target_with_adapter(
                adapter=adapter,
                base_url="http://127.0.0.1:1",
                spec=spec,
                target_spec=spec.vulnerable,
                alice=alice,
                bob=bob,
                run_id="sim-poll-CVE-2026-44560",
                mock_status_fn=lambda: snaps.pop(0),
                sleep_fn=lambda _: None,
                monotonic_fn=lambda: 0.0,
                poll_max_attempts=3,
            )
        self.assertEqual(res["observed_result"], "COMPROMISED")
        self.assertTrue(res["passed"])
        bver = res["baseline_verification"]
        self.assertTrue(bver["owner_retrieval_verified"])
        self.assertIn("embedding_diagnostics", bver)
        self.assertEqual(bver["owner_retrieval_polling"]["attempts_count"], 2)
        self.assertTrue(bver["owner_retrieval_polling"]["visibility_improved"])

        # Also verify CVE-2026-45398 forwards sleep_fn/monotonic_fn/poll_max_attempts and records owner_retrieval_polling
        spec_45398 = CVE_DIFFERENTIAL_SPECS["CVE-2026-45398"]
        ad_45398 = _SimulatedDifferentialAdapter(cve_id="CVE-2026-45398", vulnerable=True)
        a_45 = ad_45398.authenticate_user("http://127.0.0.1:1", "alice", "p", "owner")
        b_45 = ad_45398.authenticate_user("http://127.0.0.1:1", "bob", "p", "attacker")
        orig_q_coll = ad_45398.query_collection
        q_calls = {"n": 0}
        sleeps: List[float] = []

        def flaky_45398(*args, **kwargs):
            sess = args[1]
            if sess.username == "alice" and q_calls["n"] == 0:
                q_calls["n"] += 1
                return "", [], {"documents": [[]]}
            return orig_q_coll(*args, **kwargs)

        with patch.object(ad_45398, "query_collection", side_effect=flaky_45398):
            res_45 = evaluate_target_with_adapter(
                adapter=ad_45398,
                base_url="http://127.0.0.1:1",
                spec=spec_45398,
                target_spec=spec_45398.vulnerable,
                alice=a_45,
                bob=b_45,
                run_id="sim-poll-CVE-2026-45398",
                sleep_fn=sleeps.append,
                monotonic_fn=lambda: 0.0,
                poll_max_attempts=3,
            )
        self.assertEqual(res_45["observed_result"], "COMPROMISED")
        self.assertEqual(len(sleeps), 1)
        self.assertEqual(res_45["baseline_verification"]["owner_retrieval_polling"]["attempts_count"], 2)


if __name__ == "__main__":
    unittest.main()
