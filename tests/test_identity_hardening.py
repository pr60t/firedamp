"""
Security regression tests for identity lifecycle cleanup, recovery journal
integrity, fail-closed journal storage, and CLI cleanup guarantees.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from adapters.base import TargetAdapter, UserSession
from cli import run_scan_flow
from core.identity import (
    IdentityJournal,
    IdentityJournalError,
    IdentityManager,
    IntendedIdentityRecord,
    JournalValidationError,
    ProvisionedIdentityRecord,
    ProvisioningError,
    expected_usernames_for_run,
    validate_identity_records,
    validate_journal_data,
)
from core.target import TargetEnvironment


class LifecycleTestAdapter(TargetAdapter):
    """Deterministic adapter with injectable failures and server-side user state."""

    target_name = "lifecycle_test"

    def __init__(self):
        self.users: dict[str, dict] = {}
        self.deleted_users: list[str] = []
        self.admin_valid = True
        self.fail_provision_usernames: set[str] = set()
        self.create_then_fail_usernames: set[str] = set()
        self.create_then_interrupt_usernames: set[str] = set()
        self.fail_auth_usernames: set[str] = set()
        self.fail_query_usernames: set[str] = set()
        self.fail_delete_ids: set[str] = set()
        self.fail_verify_ids: set[str] = set()
        self.kill_query_usernames: set[str] = set()

    def authenticate_user(self, base_url: str, username: str, password: str, role: str = "user") -> UserSession:
        if username in self.fail_auth_usernames:
            raise RuntimeError("injected authentication failure")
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
        if username in self.fail_provision_usernames:
            raise RuntimeError("injected provisioning failure")
        uid = f"srv-id-{username}"
        email = f"{username}@firedamp-audit.internal"
        self.users[uid] = {"username": username, "role": role, "email": email, "name": username.capitalize()}
        if username in self.create_then_fail_usernames:
            raise RuntimeError("injected post-create failure")
        if username in self.create_then_interrupt_usernames:
            raise KeyboardInterrupt("injected post-create interrupt")
        return {"user_id": uid, "username": username, "email": email, "role": role}

    def get_user(self, base_url: str, admin_token: str, user_id: str):
        if not self.check_admin_permissions(base_url, admin_token):
            return None
        record = self.users.get(user_id)
        return {"id": user_id, **record} if record else None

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

    def delete_user(self, base_url: str, admin_token: str, user_id: str) -> bool:
        if user_id in self.fail_delete_ids:
            return False
        self.users.pop(user_id, None)
        self.deleted_users.append(user_id)
        return True

    def verify_user_deleted(self, base_url: str, admin_token: str, user_id: str) -> bool:
        if user_id in self.fail_verify_ids:
            return False
        return user_id not in self.users

    def ingest_document(self, base_url: str, session: UserSession, document) -> str:
        return "doc-123"

    def query_rag(self, base_url: str, session: UserSession, prompt: str, files=None):
        if session.username in self.kill_query_usernames:
            raise KeyboardInterrupt("injected interruption")
        if session.username in self.fail_query_usernames:
            raise RuntimeError("injected probe failure")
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


class JournalTestBase(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="firedamp_security_journal_")
        self.base = Path(self.test_dir) / "journals"
        self.journal = IdentityJournal(base_dir=self.base)
        self.manager = IdentityManager(journal=self.journal)
        self.adapter = LifecycleTestAdapter()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def write_valid_journal(self, run_id: str, target_url: str = "https://127.0.0.1:8080"):
        alice, bob = expected_usernames_for_run(run_id)
        records = [
            ProvisionedIdentityRecord(alice, "user", f"srv-alice-{run_id}", email=f"{alice}@firedamp-audit.internal"),
            ProvisionedIdentityRecord(bob, "user", f"srv-bob-{run_id}", email=f"{bob}@firedamp-audit.internal"),
        ]
        for record in records:
            self.adapter.users[record.user_id] = {
                "username": record.username,
                "role": "user",
                "email": record.email,
                "name": record.username.capitalize(),
            }
        self.journal.write_journal(run_id, target_url, "lifecycle_test", records, status="provisioned")
        return records, alice, bob


class TestJournalSecurity(JournalTestBase):
    def test_failed_directory_chmod_is_fatal_and_does_not_fall_back_to_tmp(self):
        with patch("core.identity.os.chmod", side_effect=PermissionError("denied")):
            with self.assertRaises(IdentityJournalError):
                IdentityJournal(base_dir=self.base)

    def test_symlinked_journal_directory_is_rejected(self):
        target = Path(self.test_dir) / "real"
        target.mkdir(mode=0o700)
        link = Path(self.test_dir) / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(IdentityJournalError):
            IdentityJournal(base_dir=link)

    def test_non_directory_journal_path_is_rejected_without_fallback(self):
        file_path = Path(self.test_dir) / "not_a_dir"
        file_path.write_text("x", encoding="utf-8")
        with self.assertRaises(IdentityJournalError):
            IdentityJournal(base_dir=file_path)

    def test_unsafe_journal_file_permissions_are_rejected(self):
        self.write_valid_journal("run-mode")
        path = self.journal._get_journal_path("run-mode")
        os.chmod(path, 0o644)
        with self.assertRaises(IdentityJournalError):
            self.journal.read_journal("run-mode")

    def test_symlinked_journal_file_is_rejected_and_not_overwritten(self):
        self.write_valid_journal("run-link")
        path = self.journal._get_journal_path("run-link")
        victim = Path(self.test_dir) / "victim.json"
        victim.write_text('{"safe": true}\n', encoding="utf-8")
        os.chmod(victim, 0o600)
        path.unlink()
        path.symlink_to(victim)
        with self.assertRaises(IdentityJournalError):
            self.journal.read_journal("run-link")
        with self.assertRaises(IdentityJournalError):
            self.journal.write_journal(
                "run-link", "https://127.0.0.1:8080", "lifecycle_test", [], status="provisioned"
            )
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"safe": true}\n')

    def test_interrupted_write_preserves_previous_journal_and_cleans_temp(self):
        self.write_valid_journal("run-interrupted-write")
        path = self.journal._get_journal_path("run-interrupted-write")
        before = path.read_text(encoding="utf-8")

        real_dump = json.dump

        def exploding_dump(obj, fp, *args, **kwargs):
            fp.write('{"partial": ')
            fp.flush()
            raise OSError("simulated disk failure")

        with patch("core.identity.json.dump", side_effect=exploding_dump):
            with self.assertRaises(OSError):
                self.journal.write_journal(
                    "run-interrupted-write",
                    "https://127.0.0.1:8080",
                    "lifecycle_test",
                    [ProvisionedIdentityRecord(expected_usernames_for_run("run-interrupted-write")[0], "user", "new-id")],
                    status="provisioned",
                )

        self.assertEqual(path.read_text(encoding="utf-8"), before)
        leftovers = [p.name for p in self.base.iterdir() if p.name.startswith(".tmp_journal_")]
        self.assertEqual(leftovers, [])

    def test_concurrent_updates_are_serialized_and_do_not_lose_errors(self):
        self.write_valid_journal("run-concurrent")
        barrier = threading.Barrier(8)

        def worker(index: int) -> bool:
            barrier.wait()
            return self.journal.update_status("run-concurrent", f"status-{index}", error=f"error-{index}")

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))
        self.assertTrue(all(results))

        entry = self.journal.read_journal("run-concurrent")
        self.assertIsNotNone(entry)
        self.assertEqual(len(entry["errors"]), 8)
        self.assertEqual(set(entry["errors"]), {f"error-{i}" for i in range(8)})
        mode = stat.S_IMODE(os.stat(self.journal._get_journal_path("run-concurrent")).st_mode)
        self.assertEqual(mode, 0o600)

    def test_journal_never_persists_passwords_or_tokens(self):
        self.write_valid_journal("run-secret-free")
        content = self.journal._get_journal_path("run-secret-free").read_text(encoding="utf-8")
        self.assertNotIn("password", content.lower())
        self.assertNotIn("token", content.lower())


class TestJournalValidation(JournalTestBase):
    def _mutate(self, run_id: str, mutator):
        path = self.journal._get_journal_path(run_id)
        data = json.loads(path.read_text(encoding="utf-8"))
        mutator(data)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.chmod(path, 0o600)

    def assert_recovery_refused(self, run_id: str, expected_fragment: str):
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn(expected_fragment, message)
        self.assertEqual(self.adapter.deleted_users, [])

    def test_modified_schema_version_is_rejected(self):
        self.write_valid_journal("run-schema")
        self._mutate("run-schema", lambda d: d.__setitem__("schema_version", "2.0"))
        self.assert_recovery_refused("run-schema", "schema version")

    def test_modified_run_id_is_rejected(self):
        self.write_valid_journal("run-id-original")
        self._mutate("run-id-original", lambda d: d.__setitem__("run_id", "run-id-other"))
        self.assert_recovery_refused("run-id-original", "run ID")

    def test_unexpected_username_is_rejected(self):
        self.write_valid_journal("run-username")
        self._mutate("run-username", lambda d: d["identities"][0].__setitem__("username", "alice_owner"))
        self.assert_recovery_refused("run-username", "not run-scoped")

    def test_operator_account_forgery_is_rejected(self):
        self.write_valid_journal("run-forged")
        self._mutate("run-forged", lambda d: d["identities"][0].__setitem__("username", "bob_attacker"))
        self.assert_recovery_refused("run-forged", "not run-scoped")

    def test_unexpected_admin_role_is_rejected(self):
        self.write_valid_journal("run-role")
        self._mutate("run-role", lambda d: d["identities"][0].__setitem__("role", "admin"))
        self.assert_recovery_refused("run-role", "ordinary role")

    def test_duplicate_user_ids_are_rejected(self):
        self.write_valid_journal("run-dupe-id")
        self._mutate(
            "run-dupe-id",
            lambda d: d["identities"][1].__setitem__("user_id", d["identities"][0]["user_id"]),
        )
        self.assert_recovery_refused("run-dupe-id", "duplicate user ID")

    def test_duplicate_usernames_are_rejected(self):
        self.write_valid_journal("run-dupe-name")
        self._mutate(
            "run-dupe-name",
            lambda d: d["identities"][1].__setitem__("username", d["identities"][0]["username"]),
        )
        self.assert_recovery_refused("run-dupe-name", "Duplicate username")

    def test_missing_user_id_is_rejected(self):
        self.write_valid_journal("run-missing-id")
        self._mutate("run-missing-id", lambda d: d["identities"][0].pop("user_id"))
        self.assert_recovery_refused("run-missing-id", "no server user ID")

    def test_malformed_user_id_is_rejected(self):
        self.write_valid_journal("run-malformed-id")
        self._mutate("run-malformed-id", lambda d: d["identities"][0].__setitem__("user_id", "../other"))
        self.assert_recovery_refused("run-malformed-id", "malformed server user ID")

    def test_dot_segment_user_ids_are_rejected(self):
        for run_id, user_id in (("run-dot", "."), ("run-dotdot", "..")):
            self.write_valid_journal(run_id)
            self._mutate(run_id, lambda d, uid=user_id: d["identities"][0].__setitem__("user_id", uid))
            self.assert_recovery_refused(run_id, "malformed server user ID")

    def test_email_only_server_record_cannot_authorise_operator_deletion(self):
        self.write_valid_journal("run-email-only")
        operator_id = "operator-existing-id"
        operator_email = "operator@example.internal"
        self.adapter.users[operator_id] = {"role": "user", "email": operator_email}
        self._mutate(
            "run-email-only",
            lambda d: (
                d["identities"][0].__setitem__("user_id", operator_id),
                d["identities"][0].__setitem__("email", operator_email),
            ),
        )
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-email-only", admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("no canonical username field", message)
        self.assertIn(operator_id, self.adapter.users)

    def test_display_name_only_server_record_cannot_authorise_deletion(self):
        self.write_valid_journal("run-display-name-only")
        target_uid = "srv-alice-run-display-name-only"
        alice_name, _ = expected_usernames_for_run("run-display-name-only")
        self.adapter.users[target_uid] = {
            "name": alice_name.capitalize(),
            "role": "user",
            "email": f"{alice_name}@firedamp-audit.internal",
        }
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-display-name-only", admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("no canonical username field", message)
        self.assertIn(target_uid, self.adapter.users)

    def test_canonical_username_mismatch_prevents_deletion(self):
        records, _, _ = self.write_valid_journal("run-canonical-mismatch")
        target_uid = records[0].user_id
        self.adapter.users[target_uid]["name"] = records[0].username.capitalize()
        self.adapter.users[target_uid]["email"] = records[0].email
        self.adapter.users[target_uid]["username"] = "renamed_operator_account"
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-canonical-mismatch", admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("canonical username does not match", message)
        self.assertIn(target_uid, self.adapter.users)

    def test_missing_identity_list_is_rejected(self):
        self.write_valid_journal("run-no-list")
        self._mutate("run-no-list", lambda d: d.pop("identities"))
        self.assert_recovery_refused("run-no-list", "must be a list")

    def test_mismatched_target_url_binding_is_rejected(self):
        self.write_valid_journal("run-target")
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-target",
                target_url="https://127.0.0.1:9999",
                admin_token="valid-admin-token",
            )
        self.assertFalse(success)
        self.assertIn("does not match the journal target binding", message)
        self.assertEqual(self.adapter.deleted_users, [])

    def test_mismatched_adapter_binding_is_rejected(self):
        self.write_valid_journal("run-adapter")
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-adapter",
                adapter_name="openwebui",
                admin_token="valid-admin-token",
            )
        self.assertFalse(success)
        self.assertIn("adapter does not match", message)
        self.assertEqual(self.adapter.deleted_users, [])

    def test_server_side_username_mismatch_prevents_deletion(self):
        records, _, _ = self.write_valid_journal("run-server-name")
        wrong_uid = records[0].user_id
        self.adapter.users[wrong_uid]["username"] = "manually_configured_user"
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-server-name", admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("username does not match", message)
        self.assertIn(wrong_uid, self.adapter.users)

    def test_server_side_admin_role_prevents_deletion(self):
        records, _, _ = self.write_valid_journal("run-server-role")
        target_uid = records[0].user_id
        self.adapter.users[target_uid]["role"] = "admin"
        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id="run-server-role", admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("not an ordinary user", message)
        self.assertIn(target_uid, self.adapter.users)

    def test_recovery_never_deletes_unlisted_operator_accounts(self):
        self.write_valid_journal("run-preserve")
        self.adapter.users["operator-alice-id"] = {
            "username": "alice_owner", "role": "user", "email": "alice_owner@example.internal"
        }
        self.adapter.users["operator-bob-id"] = {
            "username": "bob_attacker", "role": "user", "email": "bob_attacker@example.internal"
        }

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, _ = self.manager.recover_and_cleanup_run(
                run_id="run-preserve", admin_token="valid-admin-token"
            )
        self.assertTrue(success)
        self.assertIn("operator-alice-id", self.adapter.users)
        self.assertIn("operator-bob-id", self.adapter.users)
        self.assertNotIn("srv-alice-run-preserve", self.adapter.users)
        self.assertNotIn("srv-bob-run-preserve", self.adapter.users)


class TestCleanupVerification(JournalTestBase):
    def _provision(self, run_id: str):
        return self.manager.provision_identities(
            adapter=self.adapter,
            base_url="https://127.0.0.1:8080",
            admin_token="valid-admin-token",
            run_id=run_id,
        )

    def test_delete_failure_keeps_journal_actionable_and_not_cleaned(self):
        _, _, records = self._provision("run-delete-fails")
        self.adapter.fail_delete_ids.add(records[0].user_id)
        success, failures = self.manager.cleanup_provisioned_identities(
            adapter=self.adapter,
            base_url="https://127.0.0.1:8080",
            admin_token="valid-admin-token",
            run_id="run-delete-fails",
            records=records,
        )
        self.assertFalse(success)
        self.assertTrue(failures)
        entry = self.journal.read_journal("run-delete-fails")
        self.assertEqual(entry["status"], "cleanup_failed")
        self.assertNotEqual(entry["status"], "cleaned")
        self.assertIn(records[0].user_id, self.adapter.users)

    def test_post_delete_verification_failure_keeps_journal_not_cleaned(self):
        _, _, records = self._provision("run-verify-fails")
        self.adapter.fail_verify_ids.add(records[1].user_id)  # Alice
        success, failures = self.manager.cleanup_provisioned_identities(
            adapter=self.adapter,
            base_url="https://127.0.0.1:8080",
            admin_token="valid-admin-token",
            run_id="run-verify-fails",
            records=records,
        )
        self.assertFalse(success)
        self.assertTrue(any("Post-delete verification failed" in f for f in failures))
        entry = self.journal.read_journal("run-verify-fails")
        self.assertEqual(entry["status"], "cleanup_failed")

    def test_cleanup_is_not_claimed_cleaned_when_journal_persistence_fails(self):
        _, _, records = self._provision("run-status-persist-fails")
        with patch.object(self.journal, "update_status", return_value=False):
            success, failures = self.manager.cleanup_provisioned_identities(
                adapter=self.adapter,
                base_url="https://127.0.0.1:8080",
                admin_token="valid-admin-token",
                run_id="run-status-persist-fails",
                records=records,
            )
        self.assertFalse(success)
        self.assertTrue(any("could not be marked cleaned" in f for f in failures))
        entry = self.journal.read_journal("run-status-persist-fails")
        self.assertEqual(entry["status"], "provisioned")

    def test_already_cleaned_journal_is_idempotent_without_contacting_target(self):
        _, _, records = self._provision("run-idempotent")
        success, failures = self.manager.cleanup_provisioned_identities(
            adapter=self.adapter,
            base_url="https://127.0.0.1:8080",
            admin_token="valid-admin-token",
            run_id="run-idempotent",
            records=records,
        )
        self.assertTrue(success)
        self.assertEqual(failures, [])

        with patch.object(self.adapter, "get_user", side_effect=AssertionError("target contacted")):
            success, failures = self.manager.cleanup_provisioned_identities(
                adapter=self.adapter,
                base_url="https://127.0.0.1:8080",
                admin_token="valid-admin-token",
                run_id="run-idempotent",
                records=records,
            )
        self.assertTrue(success)
        self.assertEqual(failures, [])
        self.assertEqual(self.journal.read_journal("run-idempotent")["status"], "cleaned")

    def test_provisioning_bob_failure_rolls_back_alice_without_orphan(self):
        alice_name, bob_name = expected_usernames_for_run("run-bob-fail")
        self.adapter.fail_provision_usernames.add(bob_name)
        with self.assertRaises(RuntimeError):
            self._provision("run-bob-fail")
        self.assertEqual(self.adapter.users, {})
        entry = self.journal.read_journal("run-bob-fail")
        self.assertEqual(entry["status"], "provisioning_failed")
        self.assertEqual([i["username"] for i in entry["identities"]], [alice_name])

    def test_alice_create_that_raises_after_server_creation_is_recovered_and_rolled_back(self):
        alice_name, _ = expected_usernames_for_run("run-alice-post-create-fail")
        self.adapter.create_then_fail_usernames.add(alice_name)
        with self.assertRaises(RuntimeError):
            self._provision("run-alice-post-create-fail")
        self.assertEqual(self.adapter.users, {})
        entry = self.journal.read_journal("run-alice-post-create-fail")
        self.assertEqual(entry["status"], "provisioning_failed")
        self.assertEqual([i["username"] for i in entry["identities"]], [alice_name])

    def test_bob_create_that_raises_after_server_creation_is_recovered_and_rolled_back(self):
        alice_name, bob_name = expected_usernames_for_run("run-bob-post-create-fail")
        self.adapter.create_then_fail_usernames.add(bob_name)
        with self.assertRaises(RuntimeError):
            self._provision("run-bob-post-create-fail")
        self.assertEqual(self.adapter.users, {})
        entry = self.journal.read_journal("run-bob-post-create-fail")
        self.assertEqual(entry["status"], "provisioning_failed")
        self.assertEqual(
            [i["username"] for i in entry["identities"]],
            [alice_name, bob_name],
        )

    def test_create_interrupt_after_server_creation_is_recovered_and_rolled_back(self):
        for run_id, offset in (("run-alice-post-create-ki", 0), ("run-bob-post-create-ki", 1)):
            names = expected_usernames_for_run(run_id)
            self.adapter.create_then_interrupt_usernames.add(names[offset])
            with self.assertRaises(KeyboardInterrupt):
                self._provision(run_id)
            self.assertEqual(self.adapter.users, {})
            entry = self.journal.read_journal(run_id)
            self.assertEqual(entry["status"], "provisioning_failed")
            self.assertIn(names[offset], [i["username"] for i in entry["identities"]])

    def test_authentication_failure_rolls_back_both_accounts(self):
        alice_name, _ = expected_usernames_for_run("run-auth-fail")
        self.adapter.fail_auth_usernames.add(alice_name)
        with self.assertRaises(RuntimeError):
            self._provision("run-auth-fail")
        self.assertEqual(self.adapter.users, {})
        entry = self.journal.read_journal("run-auth-fail")
        self.assertEqual(entry["status"], "provisioning_failed")

    def test_partial_rollback_failure_is_reported_and_journal_preserved(self):
        alice_name, bob_name = expected_usernames_for_run("run-rollback-fail")
        self.adapter.fail_provision_usernames.add(bob_name)
        alice_uid = f"srv-id-{alice_name}"
        self.adapter.fail_delete_ids.add(alice_uid)
        with self.assertRaises(ProvisioningError) as ctx:
            self._provision("run-rollback-fail")
        self.assertTrue(ctx.exception.cleanup_failures)
        entry = self.journal.read_journal("run-rollback-fail")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["status"], "cleanup_failed")
        self.assertIn(alice_uid, self.adapter.users)

    def test_provisioning_refuses_without_durable_intent_journal(self):
        with patch.object(self.journal, "write_journal", side_effect=IdentityJournalError("disk failure")):
            with self.assertRaises(RuntimeError):
                self._provision("run-no-intent-journal")
        self.assertEqual(self.adapter.users, {})

    def test_intent_is_persisted_before_each_create_request(self):
        observed = []
        original = self.adapter.provision_user

        def recording_provision(base_url, admin_token, username, password, role="user"):
            entry = self.journal.read_journal("run-intent-order")
            observed.append({
                "username": username,
                "intents": [
                    (item["username"], item["state"], item["email"], item["role"])
                    for item in entry["intents"]
                ],
                "run_id": entry["run_id"],
                "target_url": entry["target_url"],
                "target_adapter": entry["target_adapter"],
            })
            return original(base_url, admin_token, username, password, role)

        self.adapter.provision_user = recording_provision
        self._provision("run-intent-order")
        alice_name, bob_name = expected_usernames_for_run("run-intent-order")

        self.assertEqual(observed[0]["username"], alice_name)
        self.assertIn(
            (alice_name, "creating", f"{alice_name}@firedamp-audit.internal", "user"),
            observed[0]["intents"],
        )
        self.assertIn(
            (bob_name, "pending", f"{bob_name}@firedamp-audit.internal", "user"),
            observed[0]["intents"],
        )
        self.assertEqual(observed[0]["run_id"], "run-intent-order")
        self.assertEqual(observed[0]["target_url"], "https://127.0.0.1:8080")
        self.assertEqual(observed[0]["target_adapter"], "lifecycle_test")

        self.assertEqual(observed[1]["username"], bob_name)
        self.assertIn(
            (bob_name, "creating", f"{bob_name}@firedamp-audit.internal", "user"),
            observed[1]["intents"],
        )

    def test_recovery_resolves_account_created_before_user_id_persistence(self):
        run_id = "run-intent-recovery"
        alice_name, bob_name = expected_usernames_for_run(run_id)
        interim_uid = "srv-alice-interrupted"
        self.adapter.users[interim_uid] = {
            "username": alice_name,
            "role": "user",
            "email": f"{alice_name}@firedamp-audit.internal",
        }
        self.journal.write_journal(
            run_id=run_id,
            target_url="https://127.0.0.1:8080",
            target_adapter="lifecycle_test",
            identities=[],
            status="provisioning_intent",
            intents=[
                IntendedIdentityRecord(
                    alice_name, "user", f"{alice_name}@firedamp-audit.internal", state="creating"
                ),
                IntendedIdentityRecord(
                    bob_name, "user", f"{bob_name}@firedamp-audit.internal", state="pending"
                ),
            ],
        )

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )
        self.assertTrue(success, message)
        self.assertNotIn(interim_uid, self.adapter.users)
        self.assertEqual(self.adapter.deleted_users, [interim_uid])
        self.assertEqual(self.journal.read_journal(run_id)["status"], "cleaned")

    def test_recovery_refuses_when_intent_has_no_exact_match(self):
        run_id = "run-intent-no-match"
        alice_name, bob_name = expected_usernames_for_run(run_id)
        self.journal.write_journal(
            run_id=run_id,
            target_url="https://127.0.0.1:8080",
            target_adapter="lifecycle_test",
            identities=[],
            status="provisioning_intent",
            intents=[
                IntendedIdentityRecord(
                    alice_name, "user", f"{alice_name}@firedamp-audit.internal", state="creating"
                ),
                IntendedIdentityRecord(
                    bob_name, "user", f"{bob_name}@firedamp-audit.internal", state="pending"
                ),
            ],
        )

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("No unambiguous exact server-side match", message)
        self.assertEqual(self.adapter.deleted_users, [])
        entry = self.journal.read_journal(run_id)
        self.assertEqual(entry["status"], "cleanup_failed")
        self.assertEqual(
            [(item["username"], item["state"]) for item in entry["intents"]],
            [(alice_name, "creating"), (bob_name, "pending")],
        )

    def test_recovery_refuses_when_intent_has_multiple_exact_matches(self):
        run_id = "run-intent-multiple"
        alice_name, bob_name = expected_usernames_for_run(run_id)
        for uid in ("srv-duplicate-1", "srv-duplicate-2"):
            self.adapter.users[uid] = {
                "username": alice_name,
                "role": "user",
                "email": f"{alice_name}@firedamp-audit.internal",
            }
        self.journal.write_journal(
            run_id=run_id,
            target_url="https://127.0.0.1:8080",
            target_adapter="lifecycle_test",
            identities=[],
            status="provisioning_intent",
            intents=[
                IntendedIdentityRecord(
                    alice_name, "user", f"{alice_name}@firedamp-audit.internal", state="creating"
                ),
                IntendedIdentityRecord(
                    bob_name, "user", f"{bob_name}@firedamp-audit.internal", state="pending"
                ),
            ],
        )

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )
        self.assertFalse(success)
        self.assertIn("Multiple exact server-side matches", message)
        self.assertEqual(self.adapter.deleted_users, [])
        self.assertIn("srv-duplicate-1", self.adapter.users)
        self.assertIn("srv-duplicate-2", self.adapter.users)
        self.assertEqual(self.journal.read_journal(run_id)["status"], "cleanup_failed")

    def test_recovery_after_crash_before_bob_intent_is_dispatched_cleans_only_alice(self):
        run_id = "run-crash-before-bob-dispatch"
        alice_name, bob_name = expected_usernames_for_run(run_id)
        alice_uid = f"srv-id-{alice_name}"
        alice_email = f"{alice_name}@firedamp-audit.internal"
        self.adapter.users[alice_uid] = {
            "username": alice_name,
            "role": "user",
            "email": alice_email,
            "name": alice_name.capitalize(),
        }
        # Exactly the durable state after Alice's ID is journaled but before the
        # process advances Bob's intent from pending to creating.
        self.journal.write_journal(
            run_id=run_id,
            target_url="https://127.0.0.1:8080",
            target_adapter="lifecycle_test",
            identities=[
                ProvisionedIdentityRecord(
                    alice_name, "user", alice_uid, email=alice_email
                )
            ],
            status="provisioning_partial",
            intents=[
                IntendedIdentityRecord(
                    alice_name, "user", alice_email, state="created", user_id=alice_uid
                ),
                IntendedIdentityRecord(
                    bob_name, "user", f"{bob_name}@firedamp-audit.internal", state="pending"
                ),
            ],
        )

        with patch("adapters.get_adapter", return_value=self.adapter), \
             patch.object(
                 self.adapter,
                 "find_users_by_username",
                 side_effect=AssertionError("a pending intent was probed"),
             ):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )

        self.assertTrue(success, message)
        self.assertEqual(self.adapter.deleted_users, [alice_uid])
        self.assertNotIn(alice_uid, self.adapter.users)
        entry = self.journal.read_journal(run_id)
        self.assertEqual(entry["status"], "cleaned")
        # Bob was never dispatched, so his intent stays pending and no lookup or
        # deletion is attempted for him.
        self.assertEqual(
            [(item["username"], item["state"]) for item in entry["intents"]],
            [(alice_name, "created"), (bob_name, "pending")],
        )

    def test_recovery_with_only_pending_intents_marks_cleaned_without_probing_target(self):
        run_id = "run-only-pending-intents"
        alice_name, bob_name = expected_usernames_for_run(run_id)
        self.journal.write_journal(
            run_id=run_id,
            target_url="https://127.0.0.1:8080",
            target_adapter="lifecycle_test",
            identities=[],
            status="provisioning_intent",
            intents=[
                IntendedIdentityRecord(
                    alice_name, "user", f"{alice_name}@firedamp-audit.internal", state="pending"
                ),
                IntendedIdentityRecord(
                    bob_name, "user", f"{bob_name}@firedamp-audit.internal", state="pending"
                ),
            ],
        )

        with patch("adapters.get_adapter", return_value=self.adapter), \
             patch.object(
                 self.adapter,
                 "find_users_by_username",
                 side_effect=AssertionError("a pending intent was probed"),
             ), \
             patch.object(
                 self.adapter,
                 "delete_user",
                 side_effect=AssertionError("a pending intent was deleted"),
             ):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )

        self.assertTrue(success, message)
        self.assertEqual(self.adapter.users, {})
        self.assertEqual(self.adapter.deleted_users, [])
        entry = self.journal.read_journal(run_id)
        self.assertEqual(entry["status"], "cleaned")
        self.assertEqual(
            [(item["username"], item["state"]) for item in entry["intents"]],
            [(alice_name, "pending"), (bob_name, "pending")],
        )

    def test_recovery_after_partial_cleanup_finishes_without_redeleting_absent_account(self):
        run_id = "run-partial-cleanup-crash"
        records, _, _ = self.write_valid_journal(run_id)
        alice_uid = records[0].user_id
        bob_uid = records[1].user_id
        # Cleanup is ordered Bob-then-Alice. Simulate the reachable crash window:
        # Bob was deleted and verified, the journal is still "cleaning", and the
        # process died before Alice was processed.
        self.adapter.users.pop(bob_uid)
        self.journal.update_status(run_id, "cleaning")

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )

        self.assertTrue(success, message)
        self.assertEqual(self.adapter.deleted_users, [alice_uid])
        self.assertNotIn(alice_uid, self.adapter.users)
        self.assertEqual(self.journal.read_journal(run_id)["status"], "cleaned")

    def test_recovery_skips_already_cleaned_alice_and_cleans_remaining_bob(self):
        run_id = "run-alice-already-clean"
        records, _, _ = self.write_valid_journal(run_id)
        alice_uid = records[0].user_id
        bob_uid = records[1].user_id
        # Equivalent to a crash after Alice was fully cleaned while Bob remained.
        # Normal cleanup deletes Bob first, but recovery must still treat Alice's
        # verified absence as already-deleted and never re-delete her.
        self.adapter.users.pop(alice_uid)
        self.journal.update_status(run_id, "cleaning")

        with patch("adapters.get_adapter", return_value=self.adapter):
            success, message = self.manager.recover_and_cleanup_run(
                run_id=run_id, admin_token="valid-admin-token"
            )

        self.assertTrue(success, message)
        self.assertEqual(self.adapter.deleted_users, [bob_uid])
        self.assertNotIn(bob_uid, self.adapter.users)
        self.assertEqual(self.journal.read_journal(run_id)["status"], "cleaned")

    def test_dry_run_cleanup_is_read_only(self):
        _, _, records = self._provision("run-dry-readonly")
        path = self.journal._get_journal_path("run-dry-readonly")
        before = path.read_bytes()
        users_before = dict(self.adapter.users)

        with patch.object(self.adapter, "get_user", side_effect=AssertionError("target contacted")), \
             patch.object(self.adapter, "delete_user", side_effect=AssertionError("delete attempted")):
            success, failures = self.manager.cleanup_provisioned_identities(
                adapter=self.adapter,
                base_url="https://127.0.0.1:8080",
                admin_token="valid-admin-token",
                run_id="run-dry-readonly",
                records=records,
                dry_run=True,
            )
        self.assertTrue(success)
        self.assertEqual(failures, [])
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.adapter.users, users_before)
        self.assertEqual(self.journal.read_journal("run-dry-readonly")["status"], "provisioned")

    def test_dry_run_cleanup_does_not_overwrite_cleaned_status(self):
        _, _, records = self._provision("run-dry-cleaned")
        success, failures = self.manager.cleanup_provisioned_identities(
            adapter=self.adapter,
            base_url="https://127.0.0.1:8080",
            admin_token="valid-admin-token",
            run_id="run-dry-cleaned",
            records=records,
        )
        self.assertTrue(success)
        self.assertEqual(failures, [])
        path = self.journal._get_journal_path("run-dry-cleaned")
        before = path.read_bytes()

        success, failures = self.manager.cleanup_provisioned_identities(
            adapter=self.adapter,
            base_url="https://127.0.0.1:8080",
            admin_token="valid-admin-token",
            run_id="run-dry-cleaned",
            records=records,
            dry_run=True,
        )
        self.assertTrue(success)
        self.assertEqual(failures, [])
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.journal.read_journal("run-dry-cleaned")["status"], "cleaned")


class TestCLICleanupGuarantees(JournalTestBase):
    def setUp(self):
        super().setUp()
        self.orig_env = {k: os.environ.get(k) for k in (
            "FIREDAMP_JOURNAL_DIR",
            "FIREDAMP_PROVISION_ADMIN_TOKEN",
            "FIREDAMP_ALICE_PASSWORD",
            "FIREDAMP_BOB_PASSWORD",
        )}
        os.environ["FIREDAMP_JOURNAL_DIR"] = str(self.base)
        os.environ["FIREDAMP_PROVISION_ADMIN_TOKEN"] = "valid-admin-token"
        os.environ["FIREDAMP_ALICE_PASSWORD"] = "AlicePass!1"
        os.environ["FIREDAMP_BOB_PASSWORD"] = "BobPass!2"

    def tearDown(self):
        for key, value in self.orig_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        super().tearDown()

    def _run_live_scan(self, suite: str = "default", **kwargs):
        env = TargetEnvironment(
            name="openwebui",
            base_url="https://127.0.0.1:8080",
            managed_by_docker=False,
        )
        manager = type("Manager", (), {"start": lambda self, timeout=15: env, "stop": lambda self, e: None})()
        with patch("cli.get_adapter", return_value=self.adapter), \
             patch("cli.RemoteTargetManager", return_value=manager):
            return run_scan_flow(
                target="openwebui",
                target_url="https://127.0.0.1:8080",
                dry_run=False,
                identity_mode="provision",
                confirm_provisioning=True,
                canaries=1,
                suite=suite,
                **kwargs,
            )

    def test_successful_scan_cleans_all_run_scoped_accounts(self):
        code = self._run_live_scan()
        self.assertEqual(code, 0)
        self.assertEqual(self.adapter.users, {})
        self.assertEqual(len(self.adapter.deleted_users), 2)

    def test_probe_exception_still_cleans_all_accounts(self):
        original = self.adapter.query_rag

        def exploding_query(base_url, session, prompt, files=None):
            if session.username.startswith("firedamp_bob_"):
                raise RuntimeError("injected probe exception")
            return original(base_url, session, prompt, files)

        self.adapter.query_rag = exploding_query
        with self.assertRaises(RuntimeError):
            self._run_live_scan()
        self.assertEqual(self.adapter.users, {})

    def test_report_export_exception_still_cleans_all_accounts(self):
        with patch("cli.reporter.export", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self._run_live_scan(output="/tmp/report.json")
        self.assertEqual(self.adapter.users, {})

    def test_interrupted_execution_still_cleans_all_accounts(self):
        original = self.adapter.query_rag

        def interrupted_query(base_url, session, prompt, files=None):
            if session.username.startswith("firedamp_bob_"):
                raise KeyboardInterrupt("injected interruption")
            return original(base_url, session, prompt, files)

        self.adapter.query_rag = interrupted_query
        with self.assertRaises(KeyboardInterrupt):
            self._run_live_scan()
        self.assertEqual(self.adapter.users, {})

    def test_cleanup_failure_makes_cli_fail_closed(self):
        original = self.adapter.delete_user

        def failing_delete(base_url, admin_token, user_id):
            return False

        self.adapter.delete_user = failing_delete
        code = self._run_live_scan()
        self.assertEqual(code, 1)
        self.assertEqual(len(self.adapter.users), 2)
        journals = list(self.base.glob("journal_*.json"))
        self.assertEqual(len(journals), 1)
        entry = json.loads(journals[0].read_text(encoding="utf-8"))
        self.assertEqual(entry["status"], "cleanup_failed")
        self.assertNotEqual(entry["status"], "cleaned")

    def test_existing_mode_never_provisions_or_deletes(self):
        env = TargetEnvironment(
            name="openwebui",
            base_url="https://127.0.0.1:8080",
            managed_by_docker=False,
        )
        manager = type("Manager", (), {"start": lambda self, timeout=15: env, "stop": lambda self, e: None})()
        with patch("cli.get_adapter", return_value=self.adapter), \
             patch("cli.RemoteTargetManager", return_value=manager):
            code = run_scan_flow(
                target="openwebui",
                target_url="https://127.0.0.1:8080",
                dry_run=False,
                identity_mode="existing",
                canaries=1,
            )
        self.assertEqual(code, 0)
        self.assertEqual(self.adapter.deleted_users, [])
        self.assertEqual(self.adapter.users, {})

    def test_dry_run_provision_never_contacts_real_target_or_deletes(self):
        with patch("cli.get_adapter", side_effect=AssertionError("real adapter contacted")), \
             patch("cli.RemoteTargetManager", side_effect=AssertionError("real target contacted")), \
             patch("cli.DockerTargetManager", side_effect=AssertionError("real docker contacted")), \
             patch.object(LifecycleTestAdapter, "delete_user", side_effect=AssertionError("real deletion attempted")):
            code = run_scan_flow(
                dry_run=True,
                identity_mode="provision",
                confirm_provisioning=True,
                canaries=1,
            )
        self.assertEqual(code, 0)


class TestValidationHelpers(unittest.TestCase):
    def test_validate_identity_records_accepts_exact_run_scope(self):
        run_id = "run-helper"
        alice, bob = expected_usernames_for_run(run_id)
        records = validate_identity_records(run_id, [
            {"username": alice, "role": "user", "user_id": "id-a"},
            {"username": bob, "role": "USER", "user_id": "id-b"},
        ])
        self.assertEqual([r.username for r in records], [alice, bob])

    def test_validate_journal_data_rejects_conflicting_target_binding(self):
        run_id = "run-helper-target"
        alice, _ = expected_usernames_for_run(run_id)
        data = {
            "schema_version": "1.0",
            "run_id": run_id,
            "target_url": "https://one.example",
            "target_adapter": "lifecycle_test",
            "identities": [{"username": alice, "role": "user", "user_id": "id-a"}],
        }
        with self.assertRaises(JournalValidationError):
            validate_journal_data(data, run_id=run_id, expected_target_url="https://two.example")


if __name__ == "__main__":
    unittest.main()
