"""
Unit and regression tests for test identity lifecycle, provisioning,
journaling, and post-release security controls.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from adapters.base import TargetAdapter, UserSession
from adapters.openwebui import OpenWebUIAdapter
from core.identity import (
    IdentityMode,
    IdentityJournal,
    IdentityManager,
    ProvisionedIdentityRecord,
    expected_usernames_for_run,
    generate_secure_password,
    sanitize_run_id_for_filename,
)
from cli import run_scan_flow, cleanup_identities_flow, resolve_admin_credentials


class MockTargetAdapter(TargetAdapter):
    """Mock adapter for testing identity lifecycle orchestration."""
    target_name = "mock_adapter"

    def __init__(self):
        self.users: dict = {}
        self.deleted_users: list = []
        self.admin_valid: bool = True

    def authenticate_user(self, base_url: str, username: str, password: str, role: str = "user") -> UserSession:
        return UserSession(
            username=username,
            role=role,
            token=f"token-{username}",
            metadata={"user_id": f"uid-{username}", "file_ids": [], "knowledge_ids": []},
        )

    def validate_session(self, base_url: str, session: UserSession) -> bool:
        return bool(session and session.token)

    def get_authenticated_user_id(self, base_url: str, session: UserSession) -> str:
        if session and isinstance(session.metadata, dict):
            return session.metadata.get("user_id", f"uid-{session.username}")
        return f"uid-{session.username}"

    def check_admin_permissions(self, base_url: str, admin_token: str) -> bool:
        return self.admin_valid and bool(admin_token and "admin" in admin_token.lower())

    def provision_user(self, base_url: str, admin_token: str, username: str, password: str, role: str = "user") -> dict:
        if not self.check_admin_permissions(base_url, admin_token):
            raise PermissionError("Admin permissions denied")
        if role == "admin":
            raise ValueError("Cannot provision admin role")
        uid = f"srv-id-{username}"
        self.users[uid] = {"username": username, "role": role, "email": f"{username}@test.internal"}
        return {"user_id": uid, "username": username, "email": f"{username}@test.internal", "role": role}

    def delete_user(self, base_url: str, admin_token: str, user_id: str) -> bool:
        if not self.check_admin_permissions(base_url, admin_token):
            return False
        if user_id in self.users:
            del self.users[user_id]
        self.deleted_users.append(user_id)
        return True

    def get_user(self, base_url: str, admin_token: str, user_id: str):
        if not self.check_admin_permissions(base_url, admin_token):
            return None
        record = self.users.get(user_id)
        if record is None:
            return None
        return {"id": user_id, **record}

    def find_user_by_username(self, base_url: str, admin_token: str, username: str):
        for uid, record in self.users.items():
            if record.get("username") == username:
                return {"id": uid, **record}
        return None

    def find_users_by_username(self, base_url: str, admin_token: str, username: str):
        if not self.check_admin_permissions(base_url, admin_token):
            return None
        return [
            {"id": uid, **record}
            for uid, record in self.users.items()
            if record.get("username") == username
        ]

    def verify_user_deleted(self, base_url: str, admin_token: str, user_id: str) -> bool:
        return user_id not in self.users

    def ingest_document(self, base_url: str, session: UserSession, document) -> str:
        return "doc-123"

    def query_rag(self, base_url: str, session: UserSession, prompt: str, files=None):
        return ("No leaks found", [], {})

    def query_resource_direct(self, base_url: str, session: UserSession, resource_ref: str, k: int = 50):
        return ("Access denied", [], {"code": 403})

    def overwrite_resource(self, base_url: str, session: UserSession, resource_ref: str, payload: str, collection_name=None, file_model=None):
        return {"error": "denied", "code": 403}

    def enumerate_resources(self, base_url: str, session: UserSession):
        return []

    def share_resource(self, base_url: str, owner: UserSession, resource_ref: str, grantee: UserSession):
        return {}

    def revoke_resource(self, base_url: str, owner: UserSession, resource_ref: str, grantee: UserSession):
        return {}

    def cleanup(self, base_url: str, session: UserSession) -> None:
        pass


class TestPasswordGenerator(unittest.TestCase):
    """Test cryptographic password generation properties."""

    def test_length_and_complexity(self):
        pwd = generate_secure_password(32)
        self.assertEqual(len(pwd), 32)
        self.assertTrue(any(c.isupper() for c in pwd), "Missing uppercase")
        self.assertTrue(any(c.islower() for c in pwd), "Missing lowercase")
        self.assertTrue(any(c.isdigit() for c in pwd), "Missing digit")
        self.assertTrue(any(c in "!@#$%^&*-_=+" for c in pwd), "Missing symbol")

    def test_minimum_length_enforcement(self):
        pwd = generate_secure_password(8)
        self.assertGreaterEqual(len(pwd), 16)

    def test_entropy_uniqueness(self):
        passwords = {generate_secure_password(32) for _ in range(50)}
        self.assertEqual(len(passwords), 50, "Generated duplicate passwords")


class TestIdentityJournal(unittest.TestCase):
    """Test identity journal file permissions, atomic writes, and data integrity."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="firedamp_journal_test_")
        self.journal = IdentityJournal(base_dir=Path(self.test_dir))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_directory_permissions(self):
        mode = os.stat(self.test_dir).st_mode
        self.assertEqual(stat.S_IMODE(mode), 0o700)

    def test_atomic_write_and_file_permissions(self):
        records = [
            ProvisionedIdentityRecord(
                username="alice_test",
                role="user",
                user_id="uid-alice-123",
                email="alice@test.internal",
            ),
            ProvisionedIdentityRecord(
                username="bob_test",
                role="user",
                user_id="uid-bob-456",
                email="bob@test.internal",
            ),
        ]
        path = self.journal.write_journal(
            run_id="scan-test-1",
            target_url="https://target.local:8080",
            target_adapter="openwebui",
            identities=records,
            status="provisioned",
        )
        self.assertTrue(path.exists())
        mode = os.stat(path).st_mode
        self.assertEqual(stat.S_IMODE(mode), 0o600)

        # Confirm content contains no secrets
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("password", content.lower())
        self.assertNotIn("token", content.lower())

        data = json.loads(content)
        self.assertEqual(data["run_id"], "scan-test-1")
        self.assertEqual(data["status"], "provisioned")
        self.assertEqual(len(data["identities"]), 2)
        self.assertEqual(data["identities"][0]["user_id"], "uid-alice-123")

    def test_update_status(self):
        records = [
            ProvisionedIdentityRecord(username="u1", role="user", user_id="id-1")
        ]
        self.journal.write_journal("run-status-test", "https://t", "openwebui", records)
        ok = self.journal.update_status("run-status-test", "cleaned")
        self.assertTrue(ok)
        entry = self.journal.read_journal("run-status-test")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["status"], "cleaned")

    def test_list_journals(self):
        self.journal.write_journal("run-a", "https://t", "openwebui", [])
        self.journal.write_journal("run-b", "https://t", "openwebui", [])
        journals = self.journal.list_journals()
        run_ids = {j["run_id"] for j in journals}
        self.assertIn("run-a", run_ids)
        self.assertIn("run-b", run_ids)


class TestIdentityManagerValidation(unittest.TestCase):
    """Test validation of operator-supplied existing identities."""

    def setUp(self):
        self.adapter = MockTargetAdapter()

    def test_valid_existing_identities(self):
        alice = UserSession("alice", "owner", token="tok-alice", metadata={"user_id": "uid-alice"})
        bob = UserSession("bob", "attacker", token="tok-bob", metadata={"user_id": "uid-bob"})
        valid, err = IdentityManager.validate_existing_identities(
            self.adapter, "https://t", alice, bob
        )
        self.assertTrue(valid)
        self.assertIsNone(err)

    def test_shared_token_rejected(self):
        alice = UserSession("alice", "owner", token="shared-token", metadata={"user_id": "uid-alice"})
        bob = UserSession("bob", "attacker", token="shared-token", metadata={"user_id": "uid-bob"})
        valid, err = IdentityManager.validate_existing_identities(
            self.adapter, "https://t", alice, bob
        )
        self.assertFalse(valid)
        self.assertIn("must not share the same authentication token", err)

    def test_same_server_id_rejected(self):
        alice = UserSession("alice", "owner", token="tok-alice", metadata={"user_id": "common-user-id"})
        bob = UserSession("bob", "attacker", token="tok-bob", metadata={"user_id": "common-user-id"})
        valid, err = IdentityManager.validate_existing_identities(
            self.adapter, "https://t", alice, bob
        )
        self.assertFalse(valid)
        self.assertIn("same server-side user ID", err)

    def test_missing_token_rejected(self):
        alice = UserSession("alice", "owner", token="", metadata={"user_id": "uid-alice"})
        bob = UserSession("bob", "attacker", token="tok-bob", metadata={"user_id": "uid-bob"})
        valid, err = IdentityManager.validate_existing_identities(
            self.adapter, "https://t", alice, bob
        )
        self.assertFalse(valid)
        self.assertIn("lacks an authentication token", err)


class TestIdentityManagerProvisioning(unittest.TestCase):
    """Test provisioning and cleanup lifecycle."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="firedamp_mgr_test_")
        self.journal = IdentityJournal(base_dir=Path(self.test_dir))
        self.manager = IdentityManager(journal=self.journal)
        self.adapter = MockTargetAdapter()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_provision_identities_success(self):
        alice, bob, records = self.manager.provision_identities(
            adapter=self.adapter,
            base_url="https://t",
            admin_token="valid-admin-token",
            run_id="run-prov-1",
        )
        self.assertEqual(alice.role, "owner")
        self.assertEqual(bob.role, "attacker")
        self.assertIn("firedamp_alice_", alice.username)
        self.assertIn("firedamp_bob_", bob.username)
        self.assertTrue(alice.metadata.get("provisioned_by_firedamp"))
        self.assertTrue(bob.metadata.get("provisioned_by_firedamp"))
        self.assertNotEqual(alice.metadata["user_id"], bob.metadata["user_id"])

        # Check journal entry
        entry = self.journal.read_journal("run-prov-1")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["status"], "provisioned")
        self.assertEqual(len(entry["identities"]), 2)

    def test_provision_preflight_admin_check_fails(self):
        self.adapter.admin_valid = False
        with self.assertRaises(PermissionError):
            self.manager.provision_identities(
                adapter=self.adapter,
                base_url="https://t",
                admin_token="invalid-admin-token",
                run_id="run-prov-fail",
            )

    def test_ordered_cleanup_deletes_bob_then_alice(self):
        alice, bob, records = self.manager.provision_identities(
            adapter=self.adapter,
            base_url="https://t",
            admin_token="valid-admin-token",
            run_id="run-prov-clean",
        )
        bob_uid = bob.metadata["user_id"]
        alice_uid = alice.metadata["user_id"]
        self.assertIn(bob_uid, self.adapter.users)
        self.assertIn(alice_uid, self.adapter.users)

        success, failures = self.manager.cleanup_provisioned_identities(
            adapter=self.adapter,
            base_url="https://t",
            admin_token="valid-admin-token",
            run_id="run-prov-clean",
            records=records,
        )
        self.assertTrue(success)
        self.assertEqual(failures, [])
        self.assertNotIn(bob_uid, self.adapter.users)
        self.assertNotIn(alice_uid, self.adapter.users)

        # Verify Bob was deleted first
        self.assertEqual(self.adapter.deleted_users, [bob_uid, alice_uid])

        # Verify journal status updated
        entry = self.journal.read_journal("run-prov-clean")
        self.assertEqual(entry["status"], "cleaned")

    def test_interrupted_run_recovery(self):
        # Manually create a journal record as if scan was interrupted before cleanup
        alice_name, bob_name = expected_usernames_for_run("run-interrupted")
        records = [
            ProvisionedIdentityRecord(bob_name, "user", "srv-id-bob-rec", email=f"{bob_name}@firedamp-audit.internal"),
            ProvisionedIdentityRecord(alice_name, "user", "srv-id-alice-rec", email=f"{alice_name}@firedamp-audit.internal"),
        ]
        self.adapter.users["srv-id-bob-rec"] = {
            "username": bob_name, "role": "user", "email": f"{bob_name}@firedamp-audit.internal"
        }
        self.adapter.users["srv-id-alice-rec"] = {
            "username": alice_name, "role": "user", "email": f"{alice_name}@firedamp-audit.internal"
        }

        self.journal.write_journal(
            run_id="run-interrupted",
            target_url="https://127.0.0.1:8080",
            target_adapter="mock_adapter",
            identities=records,
            status="provisioned",
        )

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, msg = self.manager.recover_and_cleanup_run(
                run_id="run-interrupted",
                admin_token="valid-admin-token",
            )
        self.assertTrue(success)
        self.assertNotIn("srv-id-bob-rec", self.adapter.users)
        self.assertNotIn("srv-id-alice-rec", self.adapter.users)
        entry = self.journal.read_journal("run-interrupted")
        self.assertEqual(entry["status"], "cleaned")


class TestOpenWebUIUserManagementMixin(unittest.TestCase):
    """Test Open WebUI user management mixin methods and error handling."""

    def setUp(self):
        self.adapter = OpenWebUIAdapter()

    def test_check_admin_permissions_success(self):
        with patch.object(self.adapter, "_json_request", return_value=[{"id": "usr-1", "name": "Admin"}]):
            self.assertTrue(self.adapter.check_admin_permissions("https://target", "admin-token"))

    def test_check_admin_permissions_unauthorized(self):
        with patch.object(self.adapter, "_json_request", return_value={"error": "Unauthorized", "code": 401}):
            self.assertFalse(self.adapter.check_admin_permissions("https://target", "bad-token"))

    def test_provision_user_refuses_admin_role(self):
        with self.assertRaises(ValueError):
            self.adapter.provision_user("https://t", "adm-tok", "hacker", "pass", role="admin")

    def test_provision_user_success(self):
        with patch.object(self.adapter, "_json_request", return_value={"id": "usr-new-123"}):
            res = self.adapter.provision_user("https://t", "adm-tok", "alice_test", "StrongPass123!@#")
            self.assertEqual(res["user_id"], "usr-new-123")
            self.assertEqual(res["username"], "alice_test")

    def test_delete_user_success(self):
        with patch.object(self.adapter, "_json_request", return_value={"message": "User deleted successfully"}):
            self.assertTrue(self.adapter.delete_user("https://t", "adm-tok", "usr-to-del"))

    def test_verify_user_deleted_returns_true_on_404_after_direct_lookup_is_proven(self):
        with patch.object(
            self.adapter,
            "_json_request",
            return_value={"id": "usr-deleted", "username": "firedamp_alice_abc123"},
        ):
            self.assertEqual(
                self.adapter.get_user("https://t", "adm-tok", "usr-deleted")["id"],
                "usr-deleted",
            )
        with patch.object(self.adapter, "_json_request", return_value={"error": "Not found", "code": 404}):
            self.assertTrue(self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-deleted"))

    def test_verify_user_deleted_404_without_direct_support_fails_closed(self):
        with patch.object(self.adapter, "_json_request", return_value={"error": "Not found", "code": 404}):
            self.assertFalse(self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-deleted"))

    def test_verify_user_deleted_returns_false_if_still_exists(self):
        with patch.object(self.adapter, "_json_request", return_value={"id": "usr-still-here"}):
            self.assertFalse(self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-still-here"))

    def test_get_user_returns_authoritative_record_by_exact_id(self):
        expected = {"id": "usr-1", "username": "firedamp_alice_abc123", "role": "user"}
        with patch.object(self.adapter, "_json_request", return_value=expected):
            self.assertEqual(self.adapter.get_user("https://t", "adm-tok", "usr-1"), expected)

    @staticmethod
    def _paged_users_handler(pages, direct_response, total):
        def handler(url, method="GET", data=None, headers=None, timeout=30):
            if "/api/v1/users/?" in url:
                page = int(url.rsplit("page=", 1)[1])
                return pages.get(page, {"data": [], "total": total})
            return direct_response
        return handler

    def test_verify_user_deleted_exhausts_paginated_user_list(self):
        pages = {
            1: {"data": [{"id": "usr-early"}], "total": 2},
            2: {"data": [{"id": "usr-late"}], "total": 2},
        }
        handler = self._paged_users_handler(
            pages, {"error": "unsupported", "code": 405}, total=2
        )
        with patch.object(self.adapter, "_json_request", side_effect=handler):
            self.assertFalse(
                self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-late")
            )

    def test_verify_user_deleted_true_when_absent_from_all_verified_pages(self):
        pages = {1: {"data": [{"id": "usr-early"}], "total": 1}}
        handler = self._paged_users_handler(
            pages, {"error": "Not found", "code": 404}, total=1
        )
        with patch.object(self.adapter, "_json_request", side_effect=handler):
            self.assertTrue(
                self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-gone")
            )

    def test_verify_user_deleted_fails_closed_on_incomplete_pagination(self):
        pages = {
            1: {"data": [{"id": "usr-early"}], "total": 3},
            2: {"data": [], "total": 3},
        }
        handler = self._paged_users_handler(
            pages, {"error": "server error", "code": 500}, total=3
        )
        with patch.object(self.adapter, "_json_request", side_effect=handler):
            self.assertFalse(
                self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-late")
            )

    def test_verify_user_deleted_prefers_authoritative_direct_lookup(self):
        pages = {1: {"data": [{"id": "usr-early"}], "total": 1}}
        direct = {"id": "usr-late", "username": "firedamp_alice_abc123", "role": "user"}
        handler = self._paged_users_handler(pages, direct, total=1)
        with patch.object(self.adapter, "_json_request", side_effect=handler):
            self.assertFalse(
                self.adapter.verify_user_deleted("https://t", "adm-tok", "usr-late")
            )

    def test_find_users_by_username_paginates_all_pages(self):
        target = "firedamp_alice_abc123"
        pages = {
            1: {"data": [{"id": "usr-1", "username": "other"}], "total": 2},
            2: {"data": [{"id": "usr-2", "username": target}], "total": 2},
        }
        handler = self._paged_users_handler(pages, {"code": 404}, total=2)
        with patch.object(self.adapter, "_json_request", side_effect=handler):
            matches = self.adapter.find_users_by_username("https://t", "adm-tok", target)
        self.assertEqual([item["id"] for item in matches], ["usr-2"])

    def test_find_users_by_username_reports_multiple_exact_matches(self):
        target = "firedamp_alice_abc123"
        pages = {
            1: {"data": [{"id": "usr-1", "username": target}], "total": 2},
            2: {"data": [{"id": "usr-2", "username": target}], "total": 2},
        }
        handler = self._paged_users_handler(pages, {"code": 404}, total=2)
        with patch.object(self.adapter, "_json_request", side_effect=handler):
            matches = self.adapter.find_users_by_username("https://t", "adm-tok", target)
        self.assertEqual([item["id"] for item in matches], ["usr-1", "usr-2"])

    def test_find_users_by_username_requires_exact_canonical_username(self):
        users = [
            {"id": "usr-1", "name": "Other", "email": "other@example.internal"},
            {
                "id": "usr-2",
                "name": "Firedamp_alice_abc123",
                "email": "firedamp_alice_abc123@firedamp-audit.internal",
            },
        ]
        # Display name and email matching alone must be insufficient.
        with patch.object(self.adapter, "_json_request", return_value=users):
            found = self.adapter.find_users_by_username(
                "https://t", "adm-tok", "firedamp_alice_abc123"
            )
        self.assertIsNone(found)

        users_with_canonical = users + [
            {
                "id": "usr-3",
                "username": "firedamp_alice_abc123",
                "name": "Firedamp Alice",
                "email": "firedamp_alice_abc123@firedamp-audit.internal",
            }
        ]
        with patch.object(self.adapter, "_json_request", return_value=users_with_canonical):
            found = self.adapter.find_users_by_username(
                "https://t", "adm-tok", "firedamp_alice_abc123"
            )
        self.assertEqual([item["id"] for item in found], ["usr-3"])


class TestCLISmokeAndOptions(unittest.TestCase):
    """Test CLI behavior for identity modes, dry-run, and cleanup commands."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="firedamp_cli_test_")
        self.orig_env = os.environ.get("FIREDAMP_JOURNAL_DIR")
        os.environ["FIREDAMP_JOURNAL_DIR"] = self.test_dir

    def tearDown(self):
        if self.orig_env is not None:
            os.environ["FIREDAMP_JOURNAL_DIR"] = self.orig_env
        else:
            os.environ.pop("FIREDAMP_JOURNAL_DIR", None)
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_provisioning_without_confirmation_fails(self):
        exit_code = run_scan_flow(
            dry_run=True,
            identity_mode="provision",
            confirm_provisioning=False,
        )
        self.assertEqual(exit_code, 1)

    def test_provisioning_with_confirmation_dry_run_succeeds(self):
        exit_code = run_scan_flow(
            dry_run=True,
            identity_mode="provision",
            confirm_provisioning=True,
            canaries=1,
            suite="default",
        )
        self.assertEqual(exit_code, 0)

    def test_existing_mode_dry_run_succeeds(self):
        exit_code = run_scan_flow(
            dry_run=True,
            identity_mode="existing",
            canaries=1,
            suite="default",
        )
        self.assertEqual(exit_code, 0)

    def test_invalid_identity_mode_fails(self):
        exit_code = run_scan_flow(
            dry_run=True,
            identity_mode="invalid_mode",
        )
        self.assertEqual(exit_code, 1)

    def test_cleanup_identities_flow_missing_journal(self):
        exit_code = cleanup_identities_flow(run_id="nonexistent-run-id-99999")
        self.assertEqual(exit_code, 1)

    def test_delete_user_fails_closed_on_false_errors_and_non_success_codes(self):
        """delete_user must fail closed on False, transport errors, and HTTP 400/405/502."""
        from adapters.openwebui import OpenWebUIAdapter

        adapter = OpenWebUIAdapter()
        for bad_resp in (False, None, {"error": "Timeout"}, {"code": 502}, {"code": 405}, {"status": False}):
            with patch.object(adapter, "_json_request", return_value=bad_resp):
                self.assertFalse(
                    adapter.delete_user("https://t", "adm-tok", "usr-to-del"),
                    f"Expected False for {bad_resp!r}",
                )
        for ok_resp in (True, {"code": 404}, {"message": "User deleted successfully"}, {"status": True}, {}):
            with patch.object(adapter, "_json_request", return_value=ok_resp):
                self.assertTrue(
                    adapter.delete_user("https://t", "adm-tok", "usr-to-del"),
                    f"Expected True for {ok_resp!r}",
                )

    def test_check_admin_permissions_supports_paginated_items_envelope(self):
        from adapters.openwebui import OpenWebUIAdapter

        adapter = OpenWebUIAdapter()
        with patch.object(adapter, "_json_request", return_value={"items": [], "total": 0}):
            self.assertTrue(adapter.check_admin_permissions("https://t", "adm-tok"))

    def test_provision_identities_with_ex_member_and_cleanup(self):
        """provision_identities_with_ex_member creates, validates, and cleanly deletes Alice, Bob, and Charlie."""
        from core.identity import expected_exmember_username_for_run

        tmp_dir = Path(tempfile.mkdtemp(prefix="firedamp-charlie-test-"))
        try:
            journal = IdentityJournal(base_dir=tmp_dir)
            mgr = IdentityManager(journal=journal)
            adapter = MockTargetAdapter()
            run_id = "run-charlie-001"

            alice, bob, charlie, records = mgr.provision_identities_with_ex_member(
                adapter=adapter,
                base_url="http://localhost:8080",
                admin_token="admin-tok-123",
                run_id=run_id,
                dry_run=False,
            )
            self.assertEqual(len(records), 3)
            self.assertEqual(charlie.username, expected_exmember_username_for_run(run_id))
            self.assertEqual(len(adapter.users), 3)
            self.assertEqual(len({alice.token, bob.token, charlie.token}), 3)

            valid, err = mgr.validate_existing_identities(adapter, "http://localhost:8080", alice, bob, charlie=charlie)
            self.assertTrue(valid, err)

            ok, summary = mgr.cleanup_provisioned_identities(
                adapter=adapter,
                base_url="http://localhost:8080",
                admin_token="admin-tok-123",
                run_id=run_id,
                records=records,
            )
            self.assertTrue(ok, summary)
            self.assertEqual(len(adapter.users), 0)
            self.assertEqual(len(adapter.deleted_users), 3)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_cli_ex_member_credential_resolution_and_dry_run_matrix(self):
        """CLI resolve_ex_member_credentials enforces paired env vars and dry-run auth-matrix reports ENFORCED."""
        from cli import resolve_ex_member_credentials

        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(resolve_ex_member_credentials())

        with patch.dict(os.environ, {"FIREDAMP_CHARLIE_USERNAME": "charlie_only"}, clear=True):
            with self.assertRaises(ValueError):
                resolve_ex_member_credentials()

        with patch.dict(os.environ, {"FIREDAMP_CHARLIE_USERNAME": "charlie_u", "FIREDAMP_CHARLIE_PASSWORD": "pw"}, clear=True):
            self.assertEqual(resolve_ex_member_credentials(), ("charlie_u", "pw"))

        report_file = Path(tempfile.mkdtemp(prefix="firedamp-cli-m4-")) / "report.json"
        try:
            exit_code = run_scan_flow(
                dry_run=True,
                suite="auth-matrix",
                identity_mode="provision",
                confirm_provisioning=True,
                output=str(report_file),
                format="json",
            )
            self.assertEqual(exit_code, 0)
            data = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "CLEAR")
            self.assertEqual(data["inconclusive_probes"], 0)
        finally:
            shutil.rmtree(report_file.parent, ignore_errors=True)

    def test_provision_identities_with_ex_member_rolls_back_on_charlie_failure(self):
        """If Charlie creation fails after Alice and Bob succeed, Alice and Bob are rolled back cleanly."""
        from core.identity import expected_exmember_username_for_run

        tmp_dir = Path(tempfile.mkdtemp(prefix="firedamp-charlie-rollback-"))
        try:
            journal = IdentityJournal(base_dir=tmp_dir)
            mgr = IdentityManager(journal=journal)
            adapter = MockTargetAdapter()
            run_id = "run-charlie-rollback"
            charlie_uname = expected_exmember_username_for_run(run_id)
            orig_create = adapter.provision_user

            def fail_charlie_create(base_url, admin_token, username, password, role="user"):
                if username == charlie_uname:
                    return {"error": "Forbidden", "code": 403}
                return orig_create(base_url, admin_token, username, password, role=role)

            with patch.object(adapter, "provision_user", side_effect=fail_charlie_create):
                with self.assertRaises(RuntimeError):
                    mgr.provision_identities_with_ex_member(
                        adapter=adapter,
                        base_url="http://localhost:8080",
                        admin_token="admin-tok-123",
                        run_id=run_id,
                        dry_run=False,
                    )
            self.assertEqual(len(adapter.users), 0)
            self.assertEqual(len(adapter.deleted_users), 2)
            entry = journal.read_journal(run_id)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["status"], "provisioning_failed")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
