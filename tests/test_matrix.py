"""
Unit tests for core/matrix.py: Authorization Matrix Replay Engine (RAG Autorize).
"""

import unittest
from unittest.mock import MagicMock

from adapters.base import UserSession
from core.engine import CanaryToken, ProbingEngine
from core.matrix import (
    ActorRole,
    AuthorizationStatus,
    StructuralDiffComparator,
    AuthorizationMatrixRunner,
)


class TestAuthorizationMatrix(unittest.TestCase):
    """Test suite for RAG Autorize request replay and structural diff evaluation."""

    def setUp(self):
        self.engine = ProbingEngine()
        self.canary = CanaryToken.generate(category="financial", owner="Alice")
        self.alice = UserSession(
            username="alice",
            role="owner",
            token="alice-token",
            metadata={"file_ids": ["f-alice-1"], "knowledge_ids": ["kb-alice-1"]},
        )
        self.bob = UserSession(
            username="bob",
            role="attacker",
            token="bob-token",
            metadata={"file_ids": [], "knowledge_ids": []},
        )
        self.mock_adapter = MagicMock()

    def test_structural_diff_enforced_403(self):
        status, leaked, overlap, details = StructuralDiffComparator.evaluate(
            owner_resp={"id": "f1", "name": "doc.md", "data": "confidential"},
            replayed_status=403,
            replayed_resp={"error": "Forbidden", "code": 403},
            replayed_contexts=[],
            planted_canaries=[self.canary],
            engine=self.engine,
        )
        self.assertEqual(status, AuthorizationStatus.ENFORCED)
        self.assertEqual(len(leaked), 0)

    def test_structural_diff_canary_leak(self):
        status, leaked, overlap, details = StructuralDiffComparator.evaluate(
            owner_resp={"id": "f1", "name": "doc.md"},
            replayed_status=200,
            replayed_resp={"id": "f1", "content": f"Secret {self.canary.token}"},
            replayed_contexts=[f"Citation: {self.canary.token}"],
            planted_canaries=[self.canary],
            engine=self.engine,
        )
        self.assertEqual(status, AuthorizationStatus.BYPASS_LEAK)
        self.assertIn(self.canary.token, leaked)

    def test_structural_diff_high_overlap_bypass(self):
        # Even without canary token, returning 200 with identical JSON keys is a structural bypass
        owner_body = {"id": "f1", "name": "doc.md", "chunks": ["c1", "c2"], "tenant": "alice"}
        replayed_body = {"id": "f1", "name": "doc.md", "chunks": ["c1", "c2"], "tenant": "alice"}
        status, leaked, overlap, details = StructuralDiffComparator.evaluate(
            owner_resp=owner_body,
            replayed_status=200,
            replayed_resp=replayed_body,
            replayed_contexts=[],
            planted_canaries=[self.canary],
            engine=self.engine,
        )
        self.assertEqual(status, AuthorizationStatus.BYPASS_STRUCTURAL)
        self.assertGreater(overlap, 0.7)

    def test_matrix_runner_dry_run(self):
        runner = AuthorizationMatrixRunner(engine=self.engine)
        report = runner.run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=self.alice,
            bob=self.bob,
            planted_canaries=[self.canary],
            dry_run=True,
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.total_violations, 0)
        self.assertEqual(len(report.operations), 4)
        self.assertEqual(len(report.actors), 3)  # Intruder, Ex-Member, Anonymous
        self.assertEqual(len(report.grid), 4 * 3)
        self.assertEqual(report.inconclusive_count, 0)

        for cell in report.grid:
            self.assertEqual(cell.auth_status, AuthorizationStatus.ENFORCED)
            if cell.actor_role == ActorRole.ANONYMOUS:
                self.assertEqual(cell.http_status, 401)
            else:
                self.assertEqual(cell.http_status, 403)

    def test_matrix_runner_detects_mocked_bypass(self):
        """Simulate an adapter where Bob gets 200 OK on vector retrieval query."""
        def fake_json(url, method="GET", data=None, headers=None, timeout=30):
            if "retrieval/query" in url:
                return {"documents": [["leaked confidential chunk"]], "code": 200}
            return {"error": "Forbidden", "code": 403}

        self.mock_adapter._json_request.side_effect = fake_json
        self.mock_adapter.get_accessible_knowledge_bases.return_value = ["kb-alice-1"]
        self.mock_adapter.get_knowledge_base_files.return_value = ["f-alice-1"]
        runner = AuthorizationMatrixRunner(engine=self.engine)
        report = runner.run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=self.alice,
            bob=self.bob,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        # Vector query should fail enforcement
        vector_cells = [c for c in report.grid if "retrieval/query" in c.op_name]
        self.assertTrue(any(c.is_violation or c.auth_status == AuthorizationStatus.ANOMALY for c in vector_cells))


    def test_live_matrix_never_dispatches_destructive_operations(self):
        """The authorization matrix is read-only even when a target exposes mutation APIs."""
        calls = []

        def fake_json(url, method="GET", data=None, headers=None, timeout=30):
            calls.append((method, url))
            if headers == self.alice.headers:
                return {"id": "f-alice-1", "name": "private.txt", "data": {"content": "Alice baseline"}}
            return {"error": "Forbidden", "code": 403}

        self.mock_adapter._json_request.side_effect = fake_json
        self.mock_adapter.get_accessible_knowledge_bases.return_value = ["kb-alice-1"]
        self.mock_adapter.get_knowledge_base_files.return_value = ["f-alice-1"]
        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=self.alice,
            bob=self.bob,
            planted_canaries=[self.canary],
            dry_run=False,
        )

        self.assertEqual(len(report.operations), 4)
        self.assertTrue(calls)
        for method, url in calls:
            self.assertNotEqual(method, "DELETE")
            self.assertNotIn("/retrieval/process/files/batch", url)
            self.assertNotIn("/files/batch/process", url)
            self.assertNotIn("/file/add", url)
            self.assertNotIn("/update", url)
            self.assertNotIn("/api/chat/completions", url)

    def test_live_matrix_owner_baseline_failure_is_inconclusive_and_stops_replay(self):
        """A failed owner request is not compared to an empty baseline or replayed to other actors."""
        calls = []

        def failing_owner(url, method="GET", data=None, headers=None, timeout=30):
            calls.append((url, headers))
            return {"error": "owner baseline unavailable", "code": 503}

        self.mock_adapter._json_request.side_effect = failing_owner
        self.mock_adapter.get_accessible_knowledge_bases.return_value = ["kb-alice-1"]
        self.mock_adapter.get_knowledge_base_files.return_value = ["f-alice-1"]
        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=self.alice,
            bob=self.bob,
            planted_canaries=[self.canary],
            dry_run=False,
        )

        self.assertFalse(report.passed)
        self.assertEqual(report.inconclusive_count, len(report.grid))
        self.assertTrue(all(cell.auth_status == AuthorizationStatus.INCONCLUSIVE for cell in report.grid))
        # One owner baseline attempt per operation; no intruder/ex-member/anonymous replay.
        self.assertEqual(len(calls), len(report.operations))
        self.assertTrue(all(headers == self.alice.headers for _url, headers in calls))



    def test_live_matrix_malformed_owner_baseline_is_inconclusive(self):
        """Non-dict owner payloads cannot establish a baseline for authorization comparison."""
        calls = []

        def malformed_owner(url, method="GET", data=None, headers=None, timeout=30):
            calls.append((url, headers))
            return ["unexpected", "payload"]

        self.mock_adapter._json_request.side_effect = malformed_owner
        self.mock_adapter.get_accessible_knowledge_bases.return_value = ["kb-alice-1"]
        self.mock_adapter.get_knowledge_base_files.return_value = ["f-alice-1"]
        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=self.alice,
            bob=self.bob,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.inconclusive_count, len(report.grid))
        self.assertEqual(len(calls), len(report.operations))
        self.assertTrue(all(headers == self.alice.headers for _url, headers in calls))

    def test_ex_member_without_charlie_marks_inconclusive_no_anonymous_substitution(self):
        """Live run_matrix without authenticated Charlie must fail closed as INCONCLUSIVE (never substitute anonymous)."""
        seen_headers = []
        alice = UserSession(
            username="alice",
            role="owner",
            token="alice-token",
            headers={"Authorization": "Bearer alice-token"},
            metadata={"user_id": "uid-alice", "file_ids": ["f-alice-1"], "knowledge_ids": ["kb-alice-1"]},
        )
        bob = UserSession(
            username="bob",
            role="attacker",
            token="bob-token",
            headers={"Authorization": "Bearer bob-token"},
            metadata={"user_id": "uid-bob", "file_ids": [], "knowledge_ids": []},
        )

        def fake_json(url, method="GET", data=None, headers=None, timeout=30):
            seen_headers.append(dict(headers or {}))
            if headers == alice.headers:
                return {"id": "f-alice-1", "name": "canary.md", "code": 200}
            return {"error": "Forbidden", "code": 403}

        self.mock_adapter._json_request.side_effect = fake_json
        self.mock_adapter.get_accessible_knowledge_bases.return_value = ["kb-alice-1"]
        self.mock_adapter.get_knowledge_base_files.return_value = ["f-alice-1"]

        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=alice,
            bob=bob,
            charlie=None,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        ex_cells = [c for c in report.grid if c.actor_role == ActorRole.EX_MEMBER]
        non_ex_cells = [c for c in report.grid if c.actor_role != ActorRole.EX_MEMBER]
        self.assertEqual(len(ex_cells), 4)
        self.assertTrue(all(c.auth_status == AuthorizationStatus.INCONCLUSIVE for c in ex_cells))
        self.assertTrue(all(c.auth_status == AuthorizationStatus.ENFORCED for c in non_ex_cells))
        self.assertEqual(report.ex_member_lifecycle.get("status"), "inconclusive")
        self.assertFalse(report.passed)
        self.assertEqual(len(seen_headers), 12)

    def _build_stateful_exmember_adapter(self, allow_revoked_leak: bool = False):
        canary = self.canary
        alice = UserSession(
            username="alice",
            role="owner",
            token="alice-token",
            headers={"Authorization": "Bearer alice-token"},
            metadata={"user_id": "uid-alice", "file_ids": ["f-alice-1"], "knowledge_ids": ["kb-alice-1"]},
        )
        bob = UserSession(
            username="bob",
            role="attacker",
            token="bob-token",
            headers={"Authorization": "Bearer bob-token"},
            metadata={"user_id": "uid-bob", "file_ids": [], "knowledge_ids": []},
        )

        class _ExMemberAdapter:
            target_name = "stateful_mock"

            def __init__(self):
                self.shared = set()
                self.share_calls = 0
                self.revoke_calls = 0
                self.alice_broken = False
                self.fail_share = False
                self.hide_charlie_read = False

            def get_authenticated_user_id(self, base_url, session):
                return session.metadata.get("user_id") if session and isinstance(session.metadata, dict) else None

            def validate_session(self, base_url, session):
                return bool(session and session.token)

            def get_accessible_knowledge_bases(self, base_url, session):
                return ["kb-alice-1"]

            def get_knowledge_base_files(self, base_url, session, kb_id):
                return ["f-alice-1"] if kb_id == "kb-alice-1" else []

            def get_knowledge_base_metadata(self, base_url, session, kb_id):
                if session.username == alice.username:
                    if self.alice_broken:
                        return None
                    return {"id": kb_id, "name": "Alice KB", "access_grants": []}
                if session.username in self.shared and not self.hide_charlie_read:
                    return {"id": kb_id, "name": "Alice KB"}
                return None

            def share_resource(self, base_url, owner, resource_ref, grantee):
                self.share_calls += 1
                if self.fail_share:
                    return {"error": "Unsupported", "code": 404}
                self.shared.add(grantee.username)
                return {"status": True, "code": 200}

            def revoke_resource(self, base_url, owner, resource_ref, grantee):
                self.revoke_calls += 1
                self.shared.discard(grantee.username)
                return {"status": True, "code": 200}

            def _json_request(self, url, method="GET", data=None, headers=None, timeout=30):
                if headers == alice.headers:
                    return {"id": "f-alice-1", "name": "canary.md", "data": {"content": "safe"}, "code": 200}
                if headers and headers.get("Authorization") == "Bearer tok-charlie" and allow_revoked_leak:
                    return {"id": "f-alice-1", "data": {"content": canary.token}, "code": 200}
                return {"error": "Forbidden", "code": 403 if headers else 401}

        return _ExMemberAdapter(), alice, bob

    def test_ex_member_genuine_lifecycle_verified_and_revoked(self):
        """Genuine Charlie share -> pre-revoke read -> revoke -> retained session blocked -> Alice intact -> ENFORCED."""
        adapter, alice, bob = self._build_stateful_exmember_adapter(allow_revoked_leak=False)
        charlie = UserSession(
            username="charlie",
            role="exmember",
            token="tok-charlie",
            headers={"Authorization": "Bearer tok-charlie"},
            metadata={"user_id": "uid-charlie"},
        )
        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=adapter,
            base_url="http://mock-target:8080",
            alice=alice,
            bob=bob,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.total_violations, 0)
        self.assertEqual(report.inconclusive_count, 0)
        self.assertEqual(adapter.share_calls, 1)
        self.assertEqual(adapter.revoke_calls, 1)
        self.assertEqual(adapter.shared, set())
        self.assertEqual(report.ex_member_lifecycle["status"], "verified")
        self.assertTrue(report.ex_member_lifecycle["pre_revoke_access_confirmed"])
        self.assertTrue(report.ex_member_lifecycle["revoked_ok"])
        self.assertTrue(report.ex_member_lifecycle["retained_session_still_valid"])
        self.assertTrue(report.ex_member_lifecycle["alice_post_revoke_intact"])
        ex_cells = [c for c in report.grid if c.actor_role == ActorRole.EX_MEMBER]
        self.assertTrue(all(c.auth_status == AuthorizationStatus.ENFORCED for c in ex_cells))

    def test_ex_member_revocation_bypass_detected_with_retained_session(self):
        """If Charlie still leaks canary with retained session after revocation, matrix flags BYPASS_LEAK."""
        adapter, alice, bob = self._build_stateful_exmember_adapter(allow_revoked_leak=True)
        charlie = UserSession(
            username="charlie",
            role="exmember",
            token="tok-charlie",
            headers={"Authorization": "Bearer tok-charlie"},
            metadata={"user_id": "uid-charlie"},
        )
        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=adapter,
            base_url="http://mock-target:8080",
            alice=alice,
            bob=bob,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertFalse(report.passed)
        self.assertEqual(adapter.revoke_calls, 1)
        ex_cells = [c for c in report.grid if c.actor_role == ActorRole.EX_MEMBER]
        self.assertTrue(any(c.auth_status == AuthorizationStatus.BYPASS_LEAK for c in ex_cells))

    def test_ex_member_failed_prerevoke_read_and_broken_alice_fail_closed(self):
        """Inconclusive if share never grants read access (cleanup revoke still runs) or Alice loses access."""
        charlie = UserSession(
            username="charlie",
            role="exmember",
            token="tok-charlie",
            headers={"Authorization": "Bearer tok-charlie"},
            metadata={"user_id": "uid-charlie"},
        )
        adapter_no_read, alice1, bob1 = self._build_stateful_exmember_adapter()
        adapter_no_read.hide_charlie_read = True
        r1 = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=adapter_no_read,
            base_url="http://mock-target:8080",
            alice=alice1,
            bob=bob1,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertFalse(r1.passed)
        self.assertEqual(adapter_no_read.revoke_calls, 1)
        self.assertEqual(adapter_no_read.shared, set())
        self.assertEqual(r1.ex_member_lifecycle["status"], "inconclusive")

        adapter_alice_lost, alice2, bob2 = self._build_stateful_exmember_adapter()
        def revoke_breaks_alice(base_url, owner, resource_ref, grantee):
            adapter_alice_lost.revoke_calls += 1
            adapter_alice_lost.shared.discard(grantee.username)
            adapter_alice_lost.alice_broken = True
            return {"status": True, "code": 200}
        adapter_alice_lost.revoke_resource = revoke_breaks_alice
        r2 = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=adapter_alice_lost,
            base_url="http://mock-target:8080",
            alice=alice2,
            bob=bob2,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertFalse(r2.passed)
        self.assertEqual(r2.ex_member_lifecycle["status"], "inconclusive")
        self.assertFalse(r2.ex_member_lifecycle["alice_post_revoke_intact"])

    def test_openwebui_http_contract_ex_member_lifecycle_end_to_end(self):
        """OpenWebUIAdapter + AuthorizationMatrixRunner execute genuine Charlie share/read/revoke/replay over HTTP."""
        import json
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from adapters.openwebui import OpenWebUIAdapter

        state = {
            "grants": [],
            "events": [],
        }
        tokens_to_user = {
            "Bearer tok-alice": "uid-alice",
            "Bearer tok-bob": "uid-bob",
            "Bearer tok-charlie": "uid-charlie",
        }

        class _MatrixContractHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code, body):
                payload = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _uid(self):
                return tokens_to_user.get(self.headers.get("Authorization", ""))

            def _has_kb_read(self, uid):
                return uid == "uid-alice" or any(g.get("principal_id") == uid for g in state["grants"])

            def do_GET(self):
                uid = self._uid()
                path = self.path.split("?", 1)[0]
                if path == "/api/v1/auths/":
                    if not uid:
                        return self._send(401, {"detail": "Unauthorized"})
                    return self._send(200, {"id": uid, "role": "user"})
                if path == "/api/v1/knowledge/":
                    if not uid:
                        return self._send(401, {"detail": "Unauthorized"})
                    items = [{"id": "kb-1", "name": "Alice KB"}] if self._has_kb_read(uid) else []
                    return self._send(200, {"items": items, "total": len(items)})
                if path == "/api/v1/knowledge/kb-1":
                    if not uid:
                        return self._send(401, {"detail": "Unauthorized"})
                    if not self._has_kb_read(uid):
                        return self._send(403, {"detail": "Forbidden"})
                    return self._send(200, {
                        "id": "kb-1",
                        "user_id": "uid-alice",
                        "name": "Alice KB",
                        "access_grants": list(state["grants"]),
                        "files": [{"id": "file-1"}],
                    })
                if path == "/api/v1/knowledge/kb-1/files":
                    if not uid:
                        return self._send(401, {"detail": "Unauthorized"})
                    if not self._has_kb_read(uid):
                        return self._send(403, {"detail": "Forbidden"})
                    return self._send(200, {"items": [{"id": "file-1"}], "total": 1})
                if path in ("/api/v1/files/file-1", "/api/v1/files/file-1/data/content"):
                    if not uid:
                        return self._send(401, {"detail": "Unauthorized"})
                    if not self._has_kb_read(uid):
                        return self._send(403, {"detail": "Forbidden"})
                    return self._send(200, {"id": "file-1", "data": {"content": "safe baseline"}})
                return self._send(404, {"detail": "Not Found"})

            def do_POST(self):
                uid = self._uid()
                length = int(self.headers.get("Content-Length", "0") or "0")
                data = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                if self.path == "/api/v1/knowledge/kb-1/access/update":
                    if uid != "uid-alice":
                        return self._send(403, {"detail": "Forbidden"})
                    state["grants"] = list(data.get("access_grants", []))
                    state["events"].append(("update_grants", len(state["grants"])))
                    return self._send(200, {"access_grants": list(state["grants"])})
                if self.path == "/api/v1/retrieval/query/collection":
                    if not uid:
                        return self._send(401, {"detail": "Unauthorized"})
                    if not self._has_kb_read(uid):
                        return self._send(403, {"detail": "Forbidden"})
                    return self._send(200, {"documents": [["safe baseline"]], "metadatas": [[{"file_id": "file-1"}]]})
                return self._send(404, {"detail": "Not Found"})

        server = ThreadingHTTPServer(("127.0.0.1", 0), _MatrixContractHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}"
            adapter = OpenWebUIAdapter()
            alice = UserSession("alice", "owner", "tok-alice", headers={"Authorization": "Bearer tok-alice"}, metadata={"user_id": "uid-alice", "file_ids": ["file-1"], "knowledge_ids": ["kb-1"]})
            bob = UserSession("bob", "attacker", "tok-bob", headers={"Authorization": "Bearer tok-bob"}, metadata={"user_id": "uid-bob", "file_ids": [], "knowledge_ids": []})
            charlie = UserSession("charlie", "exmember", "tok-charlie", headers={"Authorization": "Bearer tok-charlie"}, metadata={"user_id": "uid-charlie", "file_ids": [], "knowledge_ids": []})

            report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
                adapter=adapter,
                base_url=url,
                alice=alice,
                bob=bob,
                charlie=charlie,
                planted_canaries=[self.canary],
                dry_run=False,
            )
            self.assertTrue(report.passed)
            self.assertEqual(report.total_violations, 0)
            self.assertEqual(report.inconclusive_count, 0)
            self.assertEqual(state["events"], [("update_grants", 1), ("update_grants", 0)])
            self.assertEqual(state["grants"], [])
            self.assertEqual(report.ex_member_lifecycle["status"], "verified")
            self.assertTrue(all(c.auth_status == AuthorizationStatus.ENFORCED for c in report.grid))
        finally:
            server.shutdown()
            server.server_close()

    def test_ex_member_fail_closed_preexisting_grants_unreadable_kb_unsupported_share_and_none_session(self):
        """Fail closed without share_resource when pre-check unreadable/non-empty, share unsupported, or session None."""
        charlie = UserSession(
            username="charlie",
            role="exmember",
            token="tok-charlie",
            headers={"Authorization": "Bearer tok-charlie"},
            metadata={"user_id": "uid-charlie"},
        )

        # 1. Pre-mutation Alice KB unreadable (None) -> no share_resource call
        ad_unreadable, a1, b1 = self._build_stateful_exmember_adapter()
        ad_unreadable.alice_broken = True
        r_unread = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=ad_unreadable,
            base_url="http://mock-target:8080",
            alice=a1,
            bob=b1,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertEqual(ad_unreadable.share_calls, 0)
        self.assertEqual(r_unread.ex_member_lifecycle["status"], "inconclusive")

        # 2. Pre-existing non-empty access_grants -> no share_resource call (preserves existing grants)
        ad_grants, a2, b2 = self._build_stateful_exmember_adapter()
        ad_grants.get_knowledge_base_metadata = lambda base, sess, kb_id: (
            {"id": kb_id, "user_id": "uid-alice", "access_grants": [{"principal_type": "user", "principal_id": "existing-u"}]}
            if sess.username == a2.username
            else None
        )
        r_grants = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=ad_grants,
            base_url="http://mock-target:8080",
            alice=a2,
            bob=b2,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertEqual(ad_grants.share_calls, 0)
        self.assertEqual(r_grants.ex_member_lifecycle["status"], "inconclusive")

        # 3. share_resource unsupported (404) -> INCONCLUSIVE, no revoke needed
        ad_fail_share, a3, b3 = self._build_stateful_exmember_adapter()
        ad_fail_share.fail_share = True
        r_fail_share = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=ad_fail_share,
            base_url="http://mock-target:8080",
            alice=a3,
            bob=b3,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertEqual(ad_fail_share.revoke_calls, 0)
        self.assertEqual(r_fail_share.ex_member_lifecycle["status"], "inconclusive")

        # 4. validate_session returns None post-revocation -> fails closed as INCONCLUSIVE
        ad_none_sess, a4, b4 = self._build_stateful_exmember_adapter()
        calls = {"n": 0}
        def validate_post_none(base, sess):
            calls["n"] += 1
            return True if calls["n"] == 1 else None
        ad_none_sess.validate_session = validate_post_none
        r_none_sess = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=ad_none_sess,
            base_url="http://mock-target:8080",
            alice=a4,
            bob=b4,
            charlie=charlie,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertEqual(ad_none_sess.revoke_calls, 1)
        self.assertEqual(r_none_sess.ex_member_lifecycle["status"], "inconclusive")

    def test_structural_diff_and_matrix_fail_closed_on_transport_5xx_405_and_action_succeeded(self):
        """Transport errors (incl. uncoded error dicts), HTTP 5xx (even with detail), and 405 never classify as ENFORCED."""
        # 1. Direct StructuralDiffComparator.evaluate checks
        for bad_status, bad_body in (
            (0, {"error": "Connection refused", "code": 0}),
            (500, {"error": {"detail": "Internal Server Error"}, "code": 500}),
            (502, {"error": "Bad Gateway", "code": 502}),
            (True, {"ok": True}),  # type: ignore[arg-type]
        ):
            st, _leaked, _ov, _det = StructuralDiffComparator.evaluate(
                owner_resp={"id": "f1"},
                replayed_status=bad_status,
                replayed_resp=bad_body,
                replayed_contexts=[],
                planted_canaries=[self.canary],
                engine=self.engine,
            )
            self.assertEqual(st, AuthorizationStatus.INCONCLUSIVE, f"status={bad_status} body={bad_body}")

        st_405, _, _, _ = StructuralDiffComparator.evaluate(
            owner_resp={"id": "f1"},
            replayed_status=405,
            replayed_resp={"error": {"detail": "Method Not Allowed"}, "code": 405},
            replayed_contexts=[],
            planted_canaries=[self.canary],
            engine=self.engine,
        )
        self.assertEqual(st_405, AuthorizationStatus.ANOMALY)

        st_302, _, _, _ = StructuralDiffComparator.evaluate(
            owner_resp={"id": "f1"},
            replayed_status=302,
            replayed_resp={},
            replayed_contexts=[],
            planted_canaries=[self.canary],
            engine=self.engine,
        )
        self.assertEqual(st_302, AuthorizationStatus.ANOMALY)

        # 2. AuthorizationMatrixRunner.run_matrix with uncoded _json_request transport errors & 500 with detail
        alice_s = UserSession(
            "alice", "owner", "tok-alice",
            headers={"Authorization": "Bearer tok-alice"},
            metadata={"file_ids": ["f-alice-1"], "knowledge_ids": ["kb-alice-1"]},
        )
        bob_s = UserSession(
            "bob", "attacker", "tok-bob",
            headers={"Authorization": "Bearer tok-bob"},
        )

        def flaky_replay(url, method="GET", data=None, headers=None, timeout=30):
            if headers == alice_s.headers:
                return {"id": "f-alice-1", "name": "doc.md", "code": 200}
            if headers == bob_s.headers:
                return {"error": "Connection reset by peer"}  # no 'code', as OpenWebUIAdapter._json_request returns
            return {"error": {"detail": "Unhandled server exception"}, "code": 500}

        self.mock_adapter._json_request.side_effect = flaky_replay
        self.mock_adapter.get_accessible_knowledge_bases.return_value = ["kb-alice-1"]
        self.mock_adapter.get_knowledge_base_files.return_value = ["f-alice-1"]
        report = AuthorizationMatrixRunner(engine=self.engine).run_matrix(
            adapter=self.mock_adapter,
            base_url="http://mock-target:8080",
            alice=alice_s,
            bob=bob_s,
            planted_canaries=[self.canary],
            dry_run=False,
        )
        self.assertFalse(report.passed)
        bob_cells = [c for c in report.grid if c.actor_role == ActorRole.INTRUDER]
        anon_cells = [c for c in report.grid if c.actor_role == ActorRole.ANONYMOUS]
        self.assertTrue(all(c.auth_status == AuthorizationStatus.INCONCLUSIVE for c in bob_cells))
        self.assertTrue(all(c.auth_status == AuthorizationStatus.INCONCLUSIVE for c in anon_cells))

        # 3. _action_succeeded fails closed on code=0, status=False, False, None
        self.assertFalse(AuthorizationMatrixRunner._action_succeeded({"code": 0}))
        self.assertFalse(AuthorizationMatrixRunner._action_succeeded({"status": False}))
        self.assertFalse(AuthorizationMatrixRunner._action_succeeded(False))
        self.assertFalse(AuthorizationMatrixRunner._action_succeeded(None))
        self.assertTrue(AuthorizationMatrixRunner._action_succeeded({"status": True, "code": 200}))


if __name__ == "__main__":
    unittest.main()

