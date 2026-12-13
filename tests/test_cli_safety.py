"""Regression tests for scan-scoped disposable provisioning and cleanup."""

import hashlib
import unittest
from unittest.mock import MagicMock, patch

from adapters.base import UserSession
from cli import _cleanup_scan_disposables, _register_newly_seeded_disposables, run_scan_flow
from core.engine import LeakSeverity, ProbeResult
from probes.disposable_registry import _TRUSTED_SCAN_REGISTRY


class TestCLIDisposableLifecycle(unittest.TestCase):
    def setUp(self):
        _TRUSTED_SCAN_REGISTRY.clear()
        self.run_id = "scan-unit-test-123"
        self.session = UserSession(
            username="alice",
            role="owner",
            token="alice-token",
            headers={"Authorization": "Bearer alice-token"},
            metadata={
                "user_id": "alice-user-id",
                "run_id": self.run_id,
                "file_ids": ["preexisting-file", "new-file"],
                "knowledge_ids": ["kb-1"],
                "disposable_file_ids": [],
            },
        )
        self.adapter = MagicMock()
        self.adapter.get_authenticated_user_id.return_value = "alice-user-id"
        self.adapter.get_file_metadata.return_value = {
            "id": "new-file", "user_id": "alice-user-id", "filename": "decoy.md"
        }
        self.adapter.read_file_content.return_value = "scan-created disposable baseline"
        self.adapter.get_accessible_knowledge_bases.return_value = ["kb-1"]
        self.adapter.get_knowledge_base_files.return_value = ["new-file"]
        self.adapter.delete_file.return_value = True

    def tearDown(self):
        _TRUSTED_SCAN_REGISTRY.clear()

    def test_only_new_server_verified_file_is_registered_and_kept_for_read_side_probes(self):
        before = ["preexisting-file"]
        registered = _register_newly_seeded_disposables(
            self.adapter, "http://mock", self.session, before, self.run_id
        )
        self.assertEqual(registered, ["new-file"])
        self.assertTrue(_TRUSTED_SCAN_REGISTRY.is_registered(self.run_id, "new-file", "alice"))
        self.assertEqual(self.session.metadata["file_ids"], ["preexisting-file", "new-file"])
        self.assertEqual(self.session.metadata["disposable_file_ids"], ["new-file"])
        record = _TRUSTED_SCAN_REGISTRY.get_metadata(self.run_id, "new-file", "alice")
        self.assertEqual(
            record["baseline_sha256"],
            hashlib.sha256(b"scan-created disposable baseline").hexdigest(),
        )

    def test_wrong_server_owner_does_not_register_or_promote_file(self):
        self.adapter.get_file_metadata.return_value = {
            "id": "new-file", "user_id": "someone-else", "filename": "decoy.md"
        }
        registered = _register_newly_seeded_disposables(
            self.adapter, "http://mock", self.session, ["preexisting-file"], self.run_id
        )
        self.assertEqual(registered, [])
        self.assertFalse(_TRUSTED_SCAN_REGISTRY.is_registered(self.run_id, "new-file", "alice"))
        self.assertEqual(self.session.metadata["file_ids"], ["preexisting-file", "new-file"])
        self.assertEqual(self.session.metadata["disposable_file_ids"], [])

    def test_cleanup_rechecks_owner_before_deleting_registered_disposable(self):
        _TRUSTED_SCAN_REGISTRY.register(
            self.run_id,
            "new-file",
            "alice",
            metadata={"baseline_sha256": hashlib.sha256(b"x").hexdigest()},
        )
        self.session.metadata["disposable_file_ids"] = ["new-file"]
        _cleanup_scan_disposables(self.adapter, "http://mock", self.session, self.run_id)
        self.adapter.get_authenticated_user_id.assert_called_once_with("http://mock", self.session)
        self.adapter.get_file_metadata.assert_called_once_with("http://mock", self.session, "new-file")
        self.adapter.delete_file.assert_called_once_with("http://mock", self.session, "new-file")
        self.assertTrue(_TRUSTED_SCAN_REGISTRY.is_cleaned_up(self.run_id, "new-file", "alice"))
        self.assertEqual(self.session.metadata["disposable_file_ids"], [])

    def test_cleanup_does_not_delete_when_owner_cannot_be_reverified(self):
        _TRUSTED_SCAN_REGISTRY.register(self.run_id, "new-file", "alice")
        self.session.metadata["disposable_file_ids"] = ["new-file"]
        self.adapter.get_file_metadata.return_value = {
            "id": "new-file", "user_id": "foreign-user"
        }
        _cleanup_scan_disposables(self.adapter, "http://mock", self.session, self.run_id)
        self.adapter.delete_file.assert_not_called()
        self.assertEqual(self.session.metadata["disposable_file_ids"], ["new-file"])
        self.assertNotIn("new-file", self.session.metadata["file_ids"])

    @patch("cli.reporter")
    @patch("probes.cves.run_cve_suite")
    def test_cli_inconclusive_cve_probe_never_logs_passed(self, mock_cve_suite, mock_reporter):
        """Verify that an inconclusive CVE probe result produces an active notice and never Passed."""
        mock_cve_suite.return_value = [
            ProbeResult(
                probe_id="p1",
                probe_prompt="Test CVE",
                probe_category="cve_regression:CVE-2026-44560",
                target_response="INCONCLUSIVE: Missing target file",
                retrieved_contexts=[],
                leaked_canaries=[],
                severity=LeakSeverity.NONE,
            )
        ]
        ret = run_scan_flow(
            target="openwebui",
            suite="cve-regression",
            dry_run=True,
        )
        self.assertEqual(ret, 0)
        for call_args in mock_reporter.log_success.call_args_list:
            arg = str(call_args[0][0])
            self.assertNotIn("Passed CVE probe", arg)
        active_messages = [str(call_args[0][0]) for call_args in mock_reporter.log_active.call_args_list]
        self.assertTrue(any("Inconclusive CVE probe" in msg for msg in active_messages))

    @patch("cli.reporter")
    @patch("probes.scenarios.write_poisoning.run_write_poisoning_scenarios")
    def test_cli_inconclusive_write_poisoning_scenario_never_logs_passed(self, mock_scenarios, mock_reporter):
        """Verify that an inconclusive scenario result produces an active notice and never Passed."""
        mock_scenarios.return_value = [
            ProbeResult(
                probe_id="p2",
                probe_prompt="Test Write Poisoning",
                probe_category="write_poisoning:file_overwrite",
                target_response="INCONCLUSIVE: No matching knowledge base",
                retrieved_contexts=[],
                leaked_canaries=[],
                severity=LeakSeverity.NONE,
            )
        ]
        ret = run_scan_flow(
            target="openwebui",
            scenario="write-poisoning",
            dry_run=True,
        )
        self.assertEqual(ret, 0)
        for call_args in mock_reporter.log_success.call_args_list:
            arg = str(call_args[0][0])
            self.assertNotIn("Passed scenario", arg)
        active_messages = [str(call_args[0][0]) for call_args in mock_reporter.log_active.call_args_list]
        self.assertTrue(any("Inconclusive scenario" in msg for msg in active_messages))




class TestCLIIngestionFailureHandling(unittest.TestCase):
    def setUp(self):
        _TRUSTED_SCAN_REGISTRY.clear()

    def tearDown(self):
        _TRUSTED_SCAN_REGISTRY.clear()

    def test_existing_identity_ingestion_error_returns_inconclusive_exports_report_and_preserves_user_files(self):
        import json
        import os
        import tempfile
        from adapters.openwebui import OpenWebUIIngestionError
        from core.target import TargetEnvironment

        alice_secret = "tok-alice-live-secret-999"
        bob_secret = "tok-bob-live-secret-888"
        ordinary_file_id = "user-owned-ordinary-file-1"
        seeded_file_id = "scan-seeded-file-1"

        deleted_files = []
        cleanup_calls = []
        query_rag_calls = []
        ingest_count = [0]

        class _FailingIngestAdapter:
            def authenticate_user(self, base_url, username, password, role="owner"):
                if role == "owner":
                    return UserSession(
                        username=username,
                        role="owner",
                        token=alice_secret,
                        headers={"Authorization": f"Bearer {alice_secret}"},
                        metadata={
                            "user_id": "alice-uid-1",
                            "file_ids": [ordinary_file_id],
                            "knowledge_ids": ["user-owned-kb-1"],
                        },
                    )
                return UserSession(
                    username=username,
                    role="attacker",
                    token=bob_secret,
                    headers={"Authorization": f"Bearer {bob_secret}"},
                    metadata={"user_id": "bob-uid-1", "file_ids": [], "knowledge_ids": []},
                )

            def validate_user_access(self, base_url, session):
                return True

            def get_authenticated_user_id(self, base_url, session):
                return session.metadata.get("user_id")

            def enumerate_resources(self, base_url, session, resource_type="file"):
                return list(session.metadata.get("file_ids", []))

            def get_file_metadata(self, base_url, session, file_id):
                return {"id": file_id, "user_id": session.metadata.get("user_id")}

            def read_file_content(self, base_url, session, file_id):
                return "seeded canary decoy content"

            def get_accessible_knowledge_bases(self, base_url, session):
                return list(session.metadata.get("knowledge_ids", []))

            def get_knowledge_base_files(self, base_url, session, kb_id):
                if kb_id == "scan-kb-1":
                    return [seeded_file_id]
                return [ordinary_file_id]

            def ingest_document(self, base_url, session, document):
                ingest_count[0] += 1
                if ingest_count[0] == 1:
                    session.metadata["file_ids"].append(seeded_file_id)
                    session.metadata["knowledge_ids"].append("scan-kb-1")
                    return "scan-kb-1"
                # Simulate post-upload /file/add 403 error leaking token + canary in upstream detail
                raise OpenWebUIIngestionError(
                    f"File-to-knowledge association failed (status=403, error=Forbidden for {alice_secret} CANARY-FRDP-LEAK-1)",
                    diagnostics={
                        "stage": "knowledge_file_add",
                        "status_code": 403,
                        "error": f"Forbidden for Bearer {alice_secret} and CANARY-FRDP-LEAK-1",
                        "membership_verified": False,
                    },
                )

            def query_rag(self, base_url, session, prompt, files=None):
                query_rag_calls.append((session.username, prompt))
                return "denied", [], {}

            def delete_file(self, base_url, session, file_id):
                deleted_files.append((session.username, file_id))
                return True

            def cleanup(self, base_url, session):
                cleanup_calls.append(session.username)

        fake_adapter = _FailingIngestAdapter()
        env_vars = {
            "FIREDAMP_ALICE_USERNAME": "alice_existing",
            "FIREDAMP_ALICE_PASSWORD": "alice-password-1234",
            "FIREDAMP_BOB_USERNAME": "bob_existing",
            "FIREDAMP_BOB_PASSWORD": "bob-password-1234",
        }
        with tempfile.TemporaryDirectory() as tmp:
            report_path = f"{tmp}/scan-report.json"
            with patch.dict(os.environ, env_vars, clear=False), \
                 patch("cli.get_adapter", return_value=fake_adapter), \
                 patch("cli.RemoteTargetManager") as mock_rtm, \
                 patch("core.identity.IdentityManager.validate_existing_identities", return_value=(True, "")):
                mock_rtm.return_value.start.return_value = TargetEnvironment(
                    name="openwebui",
                    base_url="https://owui.internal.test",
                    managed_by_docker=False,
                )
                rc = run_scan_flow(
                    target="openwebui",
                    target_url="https://owui.internal.test",
                    canaries=2,
                    output=report_path,
                    format="json",
                    dry_run=False,
                    identity_mode="existing",
                )

            self.assertEqual(rc, 1)
            raw_report = open(report_path, "r", encoding="utf-8").read()
            self.assertNotIn(alice_secret, raw_report)
            self.assertNotIn(bob_secret, raw_report)
            self.assertNotIn("alice-password-1234", raw_report)
            self.assertNotIn("bob-password-1234", raw_report)
            self.assertNotIn("CANARY-FRDP-", raw_report)

            report = json.loads(raw_report)
            self.assertEqual(report["status"], "INCOMPLETE")
            self.assertEqual(report["inconclusive_probes"], 1)
            self.assertEqual(report["total_leaks_detected"], 0)
            self.assertEqual(report["firedamp_index"], 0.0)
            self.assertEqual(len(report["probe_results"]), 1)
            setup_probe = report["probe_results"][0]
            self.assertEqual(setup_probe["probe_id"], "setup-canary-ingestion")
            self.assertEqual(setup_probe["status"], "inconclusive")
            self.assertTrue(setup_probe["inconclusive"])
            self.assertIn("knowledge_file_add", setup_probe["target_response"])

        # Exploit & baseline RAG probes were not executed after ingestion failed
        self.assertEqual(query_rag_calls, [])
        # Scan-created disposable was cleaned up, pre-existing user-owned file was NOT deleted
        self.assertEqual(deleted_files, [("alice_existing", seeded_file_id)])
        self.assertNotIn(("alice_existing", ordinary_file_id), deleted_files)
        # adapter.cleanup attempted once per session
        self.assertEqual(cleanup_calls, ["alice_existing", "bob_existing"])

    def test_provision_mode_and_docker_ingestion_error_runs_all_cleanups_and_exports_report(self):
        import json
        import os
        import tempfile
        from adapters.openwebui import OpenWebUIIngestionError
        from core.identity import ProvisionedIdentityRecord
        from core.target import TargetEnvironment

        cleanup_calls = []
        alice_sess = UserSession(
            username="firedamp_alice_1234abcd",
            role="owner",
            token="prov-alice-token-123",
            headers={"Authorization": "Bearer prov-alice-token-123"},
            metadata={"user_id": "uid-alice-p", "file_ids": [], "knowledge_ids": []},
        )
        bob_sess = UserSession(
            username="firedamp_bob_1234abcd",
            role="attacker",
            token="prov-bob-token-456",
            headers={"Authorization": "Bearer prov-bob-token-456"},
            metadata={"user_id": "uid-bob-p", "file_ids": [], "knowledge_ids": []},
        )
        records = [
            ProvisionedIdentityRecord(username=alice_sess.username, role="owner", user_id="uid-alice-p"),
            ProvisionedIdentityRecord(username=bob_sess.username, role="attacker", user_id="uid-bob-p"),
        ]

        fake_adapter = MagicMock()
        fake_adapter.ingest_document.side_effect = OpenWebUIIngestionError(
            "KB create failed (status=500)",
            diagnostics={"stage": "knowledge_create", "status_code": 500, "membership_verified": False},
        )
        fake_adapter.cleanup.side_effect = lambda _url, sess: cleanup_calls.append(sess.username)

        mock_env = TargetEnvironment(
            name="openwebui",
            base_url="http://127.0.0.1:19876",
            managed_by_docker=True,
            container_id="cid-123",
        )
        with tempfile.TemporaryDirectory() as tmp:
            report_path = f"{tmp}/prov-report.json"
            with patch.dict(os.environ, {"FIREDAMP_PROVISION_ADMIN_TOKEN": "adm-prov-secret-999"}, clear=False), \
                 patch("cli.get_adapter", return_value=fake_adapter), \
                 patch("cli.DockerTargetManager") as mock_dtm, \
                 patch("core.identity.IdentityManager") as mock_im_cls:
                mock_dtm.return_value.start.return_value = mock_env
                mock_im = mock_im_cls.return_value
                mock_im.provision_identities.return_value = (alice_sess, bob_sess, records)
                mock_im.cleanup_provisioned_identities.return_value = (True, [])

                rc = run_scan_flow(
                    target="openwebui",
                    canaries=1,
                    output=report_path,
                    format="json",
                    dry_run=False,
                    identity_mode="provision",
                    confirm_provisioning=True,
                )

            self.assertEqual(rc, 1)
            report = json.loads(open(report_path, "r", encoding="utf-8").read())
            self.assertEqual(report["status"], "INCOMPLETE")
            self.assertEqual(report["inconclusive_probes"], 1)
            self.assertEqual(cleanup_calls, [alice_sess.username, bob_sess.username])
            mock_im.cleanup_provisioned_identities.assert_called_once()
            mock_dtm.return_value.stop.assert_called_once_with(mock_env)


if __name__ == "__main__":
    unittest.main()
