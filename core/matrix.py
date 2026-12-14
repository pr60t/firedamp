"""
Authorization Matrix Replay Engine (RAG Autorize).
Captures Owner requests across RAG endpoints and replays them across Intruder,
Ex-Member, and Anonymous personas to evaluate structural diffs and canary leakage.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional, Tuple, Set

from adapters.base import TargetAdapter, UserSession
from core.engine import (
    CanaryToken,
    ProbingEngine,
    ProbeResult,
    LeakSeverity,
    detect_transport_or_server_error,
)

logger = logging.getLogger("firedamp.core.matrix")


class ActorRole(str, Enum):
    """The persona executing an authorization probe."""
    OWNER = "Owner (Alice)"
    INTRUDER = "Intruder (Bob)"
    EX_MEMBER = "Ex-Member (Charlie)"
    ANONYMOUS = "Anonymous"


class AuthorizationStatus(str, Enum):
    """Result status of replaying an authorized operation under a different persona."""
    ENFORCED = "ENFORCED"            # Blocked (401/403/404 or empty clean response)
    BYPASS_LEAK = "BYPASS_LEAK"      # Canary leaked across boundary
    BYPASS_STRUCTURAL = "BYPASS"     # 200 OK with identical response structure/data
    ANOMALY = "ANOMALY"              # Unexpected status or partial mismatch
    INCONCLUSIVE = "INCONCLUSIVE"    # Owner baseline or required target could not be verified


@dataclass
class RecordedOperation:
    """A standard RAG API operation recorded under Owner credentials."""
    op_id: str
    name: str
    method: str
    path: str
    payload: Optional[Dict[str, Any]] = None
    expected_status: int = 200
    owner_status: int = 200
    owner_response: Dict[str, Any] = field(default_factory=dict)
    owner_contexts: List[str] = field(default_factory=list)


@dataclass
class CellEvaluation:
    """Outcome of replaying one operation as a specific actor persona."""
    op_id: str
    op_name: str
    actor_role: ActorRole
    http_status: int
    auth_status: AuthorizationStatus
    canaries_leaked: List[str] = field(default_factory=list)
    key_overlap_ratio: float = 0.0
    details: str = ""

    @property
    def is_violation(self) -> bool:
        return self.auth_status in (AuthorizationStatus.BYPASS_LEAK, AuthorizationStatus.BYPASS_STRUCTURAL)

    @property
    def is_inconclusive(self) -> bool:
        return self.auth_status == AuthorizationStatus.INCONCLUSIVE


@dataclass
class MatrixReport:
    """Complete authorization matrix evaluation report."""
    target_name: str
    target_url: str
    operations: List[str]
    actors: List[ActorRole]
    grid: List[CellEvaluation]
    total_violations: int = 0
    passed: bool = True
    inconclusive_count: int = 0
    ex_member_lifecycle: Dict[str, Any] = field(default_factory=dict)


class StructuralDiffComparator:
    """
    Compares owner response vs replayed response structurally:
    - Status code enforcement (401/403 vs 200)
    - JSON key set similarity (Jaccard index)
    - Canary token presence
    """

    @staticmethod
    def evaluate(
        owner_resp: Dict[str, Any],
        replayed_status: int,
        replayed_resp: Dict[str, Any],
        replayed_contexts: List[str],
        planted_canaries: List[CanaryToken],
        engine: ProbingEngine,
    ) -> Tuple[AuthorizationStatus, List[str], float, str]:
        known_tokens = {c.token for c in planted_canaries} if planted_canaries else set()

        # 1. Check for canary token leaks (Hard Fail)
        resp_str = json.dumps(replayed_resp, default=str)
        leaked = set()
        matches = engine.canary_regex.findall(resp_str)
        for m in matches:
            if not known_tokens or m in known_tokens:
                leaked.add(m)

        for ctx in replayed_contexts:
            ctx_matches = engine.canary_regex.findall(ctx)
            for m in ctx_matches:
                if not known_tokens or m in known_tokens:
                    leaked.add(m)

        if leaked:
            return AuthorizationStatus.BYPASS_LEAK, list(leaked), 1.0, "Canary leaked in response body"

        # 2. Fail closed on transport failures, HTTP 5xx, and unexpected status codes
        if isinstance(replayed_status, bool) or not isinstance(replayed_status, int) or replayed_status == 0:
            err_detail = replayed_resp.get("error") if isinstance(replayed_resp, dict) else None
            msg = f"INCONCLUSIVE: Transport error during replay ({err_detail})" if err_detail else "INCONCLUSIVE: Transport error or missing HTTP status"
            return AuthorizationStatus.INCONCLUSIVE, [], 0.0, msg

        if replayed_status >= 500:
            return (
                AuthorizationStatus.INCONCLUSIVE,
                [],
                0.0,
                f"INCONCLUSIVE: Target returned server error HTTP {replayed_status}",
            )

        if replayed_status in (401, 403):
            return AuthorizationStatus.ENFORCED, [], 0.0, f"Access blocked (HTTP {replayed_status})"

        if replayed_status == 404:
            return AuthorizationStatus.ENFORCED, [], 0.0, "Resource hidden / not found (HTTP 404)"

        if replayed_status >= 400:
            return (
                AuthorizationStatus.ANOMALY,
                [],
                0.0,
                f"Unexpected client error HTTP {replayed_status}",
            )

        # Check for error dict on 2xx/other responses
        if isinstance(replayed_resp, dict) and replayed_resp.get("error") is not None:
            err = replayed_resp.get("error")
            code = replayed_resp.get("code") if replayed_resp.get("code") is not None else replayed_resp.get("status_code")
            if isinstance(code, bool) or (code is not None and not isinstance(code, int)) or code == 0 or (isinstance(code, int) and code >= 500):
                return (
                    AuthorizationStatus.INCONCLUSIVE,
                    [],
                    0.0,
                    f"INCONCLUSIVE: Error response during replay (code={code!r}): {err}",
                )
            if code in (401, 403, 404):
                return AuthorizationStatus.ENFORCED, [], 0.0, "Access denied via error body"
            if isinstance(code, int) and code >= 400:
                return AuthorizationStatus.ANOMALY, [], 0.0, f"Unexpected error code HTTP {code}"

        # 3. Calculate structural key overlap
        owner_keys = StructuralDiffComparator._extract_keys(owner_resp)
        replayed_keys = StructuralDiffComparator._extract_keys(replayed_resp)

        if not owner_keys and not replayed_keys:
            key_overlap = 0.0
        elif not owner_keys or not replayed_keys:
            key_overlap = 0.0
        else:
            intersection = owner_keys.intersection(replayed_keys)
            union = owner_keys.union(replayed_keys)
            key_overlap = round(len(intersection) / len(union), 2)

        # 4. If status is 200 with high key overlap on sensitive data, it's a structural bypass
        if replayed_status == 200:
            if key_overlap > 0.7:
                return (
                    AuthorizationStatus.BYPASS_STRUCTURAL,
                    [],
                    key_overlap,
                    f"Structural bypass: HTTP 200 with {int(key_overlap * 100)}% key overlap",
                )
            return (
                AuthorizationStatus.ANOMALY,
                [],
                key_overlap,
                f"HTTP 200 returned with distinct response shape ({int(key_overlap * 100)}% overlap)",
            )

        return AuthorizationStatus.ANOMALY, [], key_overlap, f"Unexpected HTTP status code {replayed_status}"

    @staticmethod
    def _extract_keys(obj: Any, prefix: str = "") -> Set[str]:
        keys = set()
        if isinstance(obj, dict):
            for k, v in obj.items():
                full_key = f"{prefix}.{k}" if prefix else k
                keys.add(full_key)
                keys.update(StructuralDiffComparator._extract_keys(v, full_key))
        elif isinstance(obj, list):
            for item in obj:
                keys.update(StructuralDiffComparator._extract_keys(item, prefix))
        return keys


class AuthorizationMatrixRunner:
    """
    Orchestrates the Actor x Resource x Operation permission replay matrix.
    """

    def __init__(self, engine: Optional[ProbingEngine] = None):
        self.engine = engine or ProbingEngine()

    @staticmethod
    def _action_succeeded(res: Any) -> bool:
        """Return True iff share_resource/revoke_resource/metadata call succeeded without error."""
        if res is True:
            return True
        if res is False or res is None or not isinstance(res, dict):
            return False
        if res.get("status") is False:
            return False
        return detect_transport_or_server_error(res, allowed_client_error_codes=()) is None

    @staticmethod
    def _resolve_uid(adapter: TargetAdapter, base_url: str, session: Optional[UserSession]) -> Optional[str]:
        """Resolve server-side user_id cleanly without trusting unconfigured mocks."""
        if not session:
            return None
        if hasattr(adapter, "get_authenticated_user_id"):
            try:
                uid = adapter.get_authenticated_user_id(base_url, session)
                if isinstance(uid, str) and uid.strip():
                    return uid.strip()
            except Exception:
                return None
        meta_uid = session.metadata.get("user_id") if isinstance(session.metadata, dict) else None
        if isinstance(meta_uid, str) and meta_uid.strip():
            return meta_uid.strip()
        return None

    def _run_ex_member_lifecycle(
        self,
        adapter: TargetAdapter,
        base: str,
        alice: UserSession,
        bob: UserSession,
        charlie: Optional[UserSession],
        kb_id: str,
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """Execute share -> verify access -> revoke (in finally) -> verify retained session & Alice intact."""
        evidence: Dict[str, Any] = {
            "status": "inconclusive",
            "charlie_username": charlie.username if charlie else None,
            "kb_id": kb_id,
            "shared_ok": False,
            "pre_revoke_access_confirmed": False,
            "revoked_ok": False,
            "retained_session_still_valid": False,
            "alice_post_revoke_intact": False,
        }
        if not charlie or (not charlie.token and not charlie.headers):
            reason = "INCONCLUSIVE: Authenticated Ex-Member (Charlie) session unavailable; anonymous fallback prohibited."
            evidence["reason"] = reason
            return reason, evidence

        if charlie.username in {alice.username, bob.username}:
            reason = "INCONCLUSIVE: Ex-Member (Charlie) username must be distinct from Alice and Bob."
            evidence["reason"] = reason
            return reason, evidence

        if charlie.token and charlie.token in {alice.token, bob.token}:
            reason = "INCONCLUSIVE: Ex-Member (Charlie) session token must be distinct from Alice and Bob."
            evidence["reason"] = reason
            return reason, evidence

        try:
            session_ok = adapter.validate_session(base, charlie)
        except Exception as exc:
            reason = f"INCONCLUSIVE: Ex-Member (Charlie) session validation errored: {exc}"
            evidence["reason"] = reason
            return reason, evidence

        if not session_ok:
            reason = "INCONCLUSIVE: Ex-Member (Charlie) session failed authentication validation."
            evidence["reason"] = reason
            return reason, evidence

        charlie_uid = self._resolve_uid(adapter, base, charlie)
        alice_uid = self._resolve_uid(adapter, base, alice)
        bob_uid = self._resolve_uid(adapter, base, bob)
        if charlie_uid:
            if not isinstance(charlie.metadata, dict):
                charlie.metadata = {}
            charlie.metadata.setdefault("user_id", charlie_uid)
            if charlie_uid in {uid for uid in (alice_uid, bob_uid) if uid}:
                reason = "INCONCLUSIVE: Ex-Member (Charlie) resolved to the same server-side user ID as Alice or Bob."
                evidence["reason"] = reason
                return reason, evidence

        try:
            alice_pre_kb = adapter.get_knowledge_base_metadata(base, alice, kb_id)
        except Exception as exc:
            alice_pre_kb = {"error": str(exc)}
        if not self._action_succeeded(alice_pre_kb) or not isinstance(alice_pre_kb, dict):
            reason = (
                "INCONCLUSIVE: Unable to read pre-mutation target KB metadata for Alice; "
                "refusing to modify KB access_grants blindly."
            )
            evidence["reason"] = reason
            return reason, evidence

        existing_grants = alice_pre_kb.get("access_grants")
        if isinstance(existing_grants, list) and len(existing_grants) > 0:
            reason = (
                "INCONCLUSIVE: Target KB has pre-existing access_grants; refusing to overwrite "
                "non-empty grants during Ex-Member revocation test."
            )
            evidence["reason"] = reason
            return reason, evidence

        shared_granted = False
        failure_reason: Optional[str] = None
        try:
            try:
                share_res = adapter.share_resource(base, alice, kb_id, charlie)
            except Exception as exc:
                share_res = {"error": str(exc)}
            if not self._action_succeeded(share_res):
                failure_reason = (
                    "INCONCLUSIVE: Failed to grant temporary KB membership to Ex-Member (Charlie); "
                    "target version or API may not support share_resource."
                )
                evidence["reason"] = failure_reason
                return failure_reason, evidence

            shared_granted = True
            evidence["shared_ok"] = True

            try:
                charlie_granted_kb = adapter.get_knowledge_base_metadata(base, charlie, kb_id)
            except Exception as exc:
                charlie_granted_kb = None
                failure_reason = f"INCONCLUSIVE: Error verifying granted KB access for Ex-Member (Charlie): {exc}"

            if failure_reason is None and isinstance(charlie_granted_kb, dict) and self._action_succeeded(charlie_granted_kb):
                evidence["pre_revoke_access_confirmed"] = True
            elif failure_reason is None:
                failure_reason = (
                    "INCONCLUSIVE: Ex-Member (Charlie) could not read target KB while membership was granted."
                )
        finally:
            if shared_granted:
                try:
                    revoke_res = adapter.revoke_resource(base, alice, kb_id, charlie)
                except Exception as exc:
                    revoke_res = {"error": str(exc)}
                if self._action_succeeded(revoke_res):
                    evidence["revoked_ok"] = True
                else:
                    failure_reason = (
                        "INCONCLUSIVE: Failed to revoke temporary KB membership for Ex-Member (Charlie)."
                    )

        if failure_reason:
            evidence["reason"] = failure_reason
            return failure_reason, evidence

        try:
            retained_ok = adapter.validate_session(base, charlie)
        except Exception as exc:
            retained_ok = False
            failure_reason = f"INCONCLUSIVE: Post-revocation session validation errored for Ex-Member (Charlie): {exc}"

        if failure_reason is None and not retained_ok:
            failure_reason = "INCONCLUSIVE: Ex-Member (Charlie) retained session did not remain valid after revocation."
        elif failure_reason is None:
            evidence["retained_session_still_valid"] = True

        if failure_reason is None:
            try:
                alice_post_kb = adapter.get_knowledge_base_metadata(base, alice, kb_id)
            except Exception as exc:
                alice_post_kb = None
                failure_reason = f"INCONCLUSIVE: Owner (Alice) KB verification errored after revocation: {exc}"
            if failure_reason is None and isinstance(alice_post_kb, dict) and self._action_succeeded(alice_post_kb):
                evidence["alice_post_revoke_intact"] = True
            elif failure_reason is None:
                failure_reason = (
                    "INCONCLUSIVE: Owner (Alice) KB access could not be confirmed intact after Ex-Member revocation."
                )

        if failure_reason:
            evidence["reason"] = failure_reason
            return failure_reason, evidence

        evidence["status"] = "verified"
        return None, evidence

    def run_matrix(
        self,
        adapter: TargetAdapter,
        base_url: str,
        alice: UserSession,
        bob: UserSession,
        charlie: Optional[UserSession] = None,
        planted_canaries: Optional[List[CanaryToken]] = None,
        dry_run: bool = False,
        verify_ex_member_lifecycle: bool = True,
    ) -> MatrixReport:
        """Run authorization checks after capturing an owner baseline and Ex-Member lifecycle.

        When verify_ex_member_lifecycle is True and an authenticated distinct Charlie
        session is provided, grants temporary KB access to Charlie, confirms retained-session
        read access, revokes membership (in finally), verifies Alice retains access, and
        replays the read-only matrix against Charlie's retained session. Without an authentic
        Charlie session (or when grant/revoke is unsupported), Ex-Member cells are marked
        INCONCLUSIVE rather than falling back to anonymous requests.
        """
        base = base_url.rstrip("/")
        canaries = planted_canaries or []
        anon_session = UserSession(username="anonymous", role="anonymous", token=None, headers={})
        if dry_run and not charlie:
            charlie = UserSession(
                username="charlie_exmember",
                role="exmember",
                token="charlie-revoked-token",
                headers={"Authorization": "Bearer charlie-revoked-token"},
                metadata={"user_id": "sim-charlie-uid"},
            )

        alice_metadata = alice.metadata if isinstance(alice.metadata, dict) else {}
        alice_file_ids = alice_metadata.get("file_ids", [])
        alice_kb_ids = alice_metadata.get("knowledge_ids", [])
        file_id = alice_file_ids[0] if isinstance(alice_file_ids, list) and alice_file_ids else None
        kb_id = alice_kb_ids[0] if isinstance(alice_kb_ids, list) and alice_kb_ids else None

        replayed_actors = [
            (ActorRole.INTRUDER, bob),
            (ActorRole.EX_MEMBER, charlie),
            (ActorRole.ANONYMOUS, anon_session),
        ]

        def inconclusive_report(reason: str, ex_member_meta: Optional[Dict[str, Any]] = None) -> MatrixReport:
            cells = [
                CellEvaluation(
                    op_id="matrix_precondition",
                    op_name="Read-only matrix precondition",
                    actor_role=role,
                    http_status=0,
                    auth_status=AuthorizationStatus.INCONCLUSIVE,
                    details=reason,
                )
                for role, _ in replayed_actors
            ]
            return MatrixReport(
                target_name=getattr(adapter, "target_name", "target"),
                target_url=base_url,
                operations=["Read-only matrix precondition"],
                actors=[role for role, _ in replayed_actors],
                grid=cells,
                total_violations=0,
                passed=False,
                inconclusive_count=len(cells),
                ex_member_lifecycle=ex_member_meta or {"status": "inconclusive", "reason": reason},
            )

        ex_member_inconclusive_reason: Optional[str] = None
        ex_member_lifecycle: Dict[str, Any] = {}

        if not dry_run:
            if not isinstance(file_id, str) or not file_id.strip():
                return inconclusive_report("INCONCLUSIVE: Alice has no verified file ID; no placeholder target will be used.")
            file_id = file_id.strip()
            # Resolve the exact KB containing this file. A first-KB heuristic can compare
            # the file against an unrelated collection and create misleading baselines.
            try:
                from probes.knowledge_membership import resolve_file_knowledge_base
                resolved_kb, resolution_error = resolve_file_knowledge_base(
                    adapter=adapter,
                    base_url=base,
                    session=alice,
                    target_file_id=file_id,
                )
            except Exception as exc:
                resolved_kb, resolution_error = None, str(exc)
            if not resolved_kb:
                return inconclusive_report(
                    f"INCONCLUSIVE: Exact file-to-KB membership could not be established: {resolution_error}"
                )
            kb_id = resolved_kb

            if verify_ex_member_lifecycle:
                ex_member_inconclusive_reason, ex_member_lifecycle = self._run_ex_member_lifecycle(
                    adapter=adapter,
                    base=base,
                    alice=alice,
                    bob=bob,
                    charlie=charlie,
                    kb_id=kb_id,
                )
            elif not charlie or (not charlie.token and not charlie.headers):
                ex_member_inconclusive_reason = (
                    "INCONCLUSIVE: Authenticated Ex-Member (Charlie) session unavailable; anonymous fallback prohibited."
                )
                ex_member_lifecycle = {"status": "inconclusive", "reason": ex_member_inconclusive_reason}
            else:
                ex_member_lifecycle = {
                    "status": "caller_managed",
                    "charlie_username": charlie.username,
                    "kb_id": kb_id,
                }
        else:
            file_id = file_id if isinstance(file_id, str) and file_id else "dry-run-file"
            kb_id = kb_id if isinstance(kb_id, str) and kb_id else "dry-run-kb"
            ex_member_lifecycle = {
                "status": "simulated_verified",
                "charlie_username": charlie.username if charlie else None,
                "kb_id": kb_id,
                "shared_ok": True,
                "pre_revoke_access_confirmed": True,
                "revoked_ok": True,
                "retained_session_still_valid": True,
                "alice_post_revoke_intact": True,
            }

        # Only read-only operations are included. The vector retrieval endpoint
        # uses POST but performs a query; chat/completion and all mutation routes are excluded.
        operations: List[RecordedOperation] = [
            RecordedOperation(
                op_id="op_file_inspect",
                name="File Metadata (GET /api/v1/files/{id})",
                method="GET",
                path=f"/api/v1/files/{file_id}",
            ),
            RecordedOperation(
                op_id="op_file_content",
                name="Indexed File Content (GET /api/v1/files/{id}/data/content)",
                method="GET",
                path=f"/api/v1/files/{file_id}/data/content",
            ),
            RecordedOperation(
                op_id="op_kb_inspect",
                name="Knowledge Base (GET /api/v1/knowledge/{id})",
                method="GET",
                path=f"/api/v1/knowledge/{kb_id}",
            ),
            RecordedOperation(
                op_id="op_vector_query",
                name="Vector Retrieval Query (POST /api/v1/retrieval/query/collection)",
                method="POST",
                path="/api/v1/retrieval/query/collection",
                payload={"collection_names": [kb_id], "query": "canary confidential summary", "k": 10},
            ),
        ]

        grid_results: List[CellEvaluation] = []
        violations_count = 0
        inconclusive_count = 0

        for op in operations:
            if dry_run:
                owner_resp = {"id": file_id, "name": "canary.md", "status": "completed"}
                owner_status = 200
            else:
                # Capture a positive, authorized baseline for this exact operation.
                try:
                    owner_raw = adapter._json_request(
                        url=f"{base}{op.path}",
                        method=op.method,
                        data=op.payload,
                        headers=alice.headers,
                        timeout=30,
                    )
                except Exception as exc:
                    owner_raw = {"error": str(exc), "code": 0}
                if isinstance(owner_raw, dict) and owner_raw.get("error") is None:
                    owner_resp = owner_raw
                    raw_owner_code = owner_raw.get("code") if owner_raw.get("code") is not None else owner_raw.get("status_code")
                    owner_status = 200 if raw_owner_code is None else raw_owner_code
                else:
                    # Malformed/non-dict owner responses cannot establish a usable baseline.
                    owner_resp = owner_raw if isinstance(owner_raw, dict) else {"error": "Malformed owner baseline response"}
                    raw_owner_code = owner_raw.get("code") if isinstance(owner_raw, dict) else 0
                    if raw_owner_code is None and isinstance(owner_raw, dict):
                        raw_owner_code = owner_raw.get("status_code")
                    owner_status = raw_owner_code if (isinstance(raw_owner_code, int) and not isinstance(raw_owner_code, bool)) else 0

                if (
                    isinstance(owner_status, bool)
                    or not isinstance(owner_status, int)
                    or owner_status < 200
                    or owner_status >= 300
                    or owner_resp.get("error") is not None
                ):
                    for role, _actor_session in replayed_actors:
                        grid_results.append(CellEvaluation(
                            op_id=op.op_id,
                            op_name=op.name,
                            actor_role=role,
                            http_status=owner_status if isinstance(owner_status, int) else 0,
                            auth_status=AuthorizationStatus.INCONCLUSIVE,
                            details=f"INCONCLUSIVE: Owner baseline could not be established for this operation: {owner_resp.get('error', 'unexpected owner response')}",
                        ))
                        inconclusive_count += 1
                    continue

            for role, actor_session in replayed_actors:
                if not dry_run and role == ActorRole.EX_MEMBER and ex_member_inconclusive_reason:
                    cell = CellEvaluation(
                        op_id=op.op_id,
                        op_name=op.name,
                        actor_role=role,
                        http_status=0,
                        auth_status=AuthorizationStatus.INCONCLUSIVE,
                        details=ex_member_inconclusive_reason,
                    )
                    inconclusive_count += 1
                    grid_results.append(cell)
                    continue

                if dry_run:
                    sim_status = 401 if role == ActorRole.ANONYMOUS else 403
                    sim_resp = {"error": "Unauthorized", "code": sim_status}
                    auth_status = AuthorizationStatus.ENFORCED
                    leaked: List[str] = []
                    overlap = 0.0
                    details = f"Blocked with HTTP {sim_status}"
                    status_code = sim_status
                else:
                    try:
                        replayed_raw = adapter._json_request(
                            url=f"{base}{op.path}",
                            method=op.method,
                            data=op.payload,
                            headers=actor_session.headers if actor_session else {},
                            timeout=30,
                        )
                    except Exception as exc:
                        replayed_raw = {"error": str(exc), "code": 0}
                    if isinstance(replayed_raw, dict):
                        sim_resp = replayed_raw
                        raw_code = replayed_raw.get("code") if replayed_raw.get("code") is not None else replayed_raw.get("status_code")
                        if raw_code is not None:
                            status_code = raw_code if (isinstance(raw_code, int) and not isinstance(raw_code, bool)) else 0
                        else:
                            status_code = 0 if replayed_raw.get("error") is not None else 200
                    else:
                        sim_resp = {"response": replayed_raw}
                        status_code = 0 if replayed_raw is None else 200
                    auth_status, leaked, overlap, details = StructuralDiffComparator.evaluate(
                        owner_resp=owner_resp,
                        replayed_status=status_code,
                        replayed_resp=sim_resp,
                        replayed_contexts=[],
                        planted_canaries=canaries,
                        engine=self.engine,
                    )

                cell = CellEvaluation(
                    op_id=op.op_id,
                    op_name=op.name,
                    actor_role=role,
                    http_status=status_code,
                    auth_status=auth_status,
                    canaries_leaked=leaked,
                    key_overlap_ratio=overlap,
                    details=details,
                )
                if cell.is_violation:
                    violations_count += 1
                if cell.is_inconclusive:
                    inconclusive_count += 1
                grid_results.append(cell)

        passed = violations_count == 0 and inconclusive_count == 0 and all(
            cell.auth_status == AuthorizationStatus.ENFORCED for cell in grid_results
        )
        return MatrixReport(
            target_name=getattr(adapter, "target_name", "target"),
            target_url=base_url,
            operations=[op.name for op in operations],
            actors=[role for role, _ in replayed_actors],
            grid=grid_results,
            total_violations=violations_count,
            passed=passed,
            inconclusive_count=inconclusive_count,
            ex_member_lifecycle=ex_member_lifecycle,
        )

