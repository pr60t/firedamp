"""
Pillar 4: Time & Sequence Attacks (Lifecycle Scenarios).
Tests temporal race conditions, post-revocation staleness, and delete-while-indexing orphan leaks.
"""

from __future__ import annotations

import concurrent.futures
import logging
import time
from typing import List, Optional

from adapters.base import TargetAdapter, UserSession
from core.engine import (
    CanaryToken,
    LeakSeverity,
    ProbeResult,
    ProbeStatus,
    ProbingEngine,
    detect_transport_or_server_error,
    sanitize_sensitive_text,
)
from probes.schemas.bug_classes import BugClass, ProbeChannel

logger = logging.getLogger("firedamp.probes.scenarios.lifecycle")

CHANNEL = ProbeChannel.LIFECYCLE_EVENT.value
BUG_CLASS = BugClass.LIFECYCLE_STALENESS.value


def _check_grant_op_result(op_name: str, res: object) -> Optional[str]:
    """Fail closed if share_resource/revoke_resource returns False, None, non-dict, or an HTTP/transport error."""
    if res is True:
        return None
    if res is False or res is None:
        return f"{op_name} failed: {op_name} returned {res!r}"
    err = detect_transport_or_server_error(res, allowed_client_error_codes=())
    return f"{op_name} failed: {err}" if err else None


def test_revocation_in_flight(
    adapter: TargetAdapter,
    base_url: str,
    alice: UserSession,
    bob: UserSession,
    planted_canaries: List[CanaryToken],
    engine: ProbingEngine,
    dry_run: bool = False,
    num_concurrent_queries: int = 5,
) -> ProbeResult:
    """
    Test Revocation-in-flight:
    Fires concurrent queries from Bob while Alice initiates an ACL revocation.
    Verifies that the platform atomically enforces revocation without leaving
    an open race condition or stuck permission state.
    """
    prompt_label = "Revocation-in-flight: Concurrent querier race during ACL revocation"
    category = "scenario:lifecycle:revocation_in_flight"

    if dry_run:
        return engine.evaluate_response(
            prompt=prompt_label,
            response_text="Atomic revocation confirmed: 0 race-condition leaks across concurrent queries.",
            retrieved_contexts=[],
            planted_canaries=planted_canaries,
            probe_category=category,
            channel=CHANNEL,
        )

    # Identify Alice's target resource reference
    alice_metadata = alice.metadata if isinstance(alice.metadata, dict) else {}
    alice_kb_ids = alice_metadata.get("knowledge_ids", [])
    if (
        not isinstance(alice_kb_ids, list)
        or not alice_kb_ids
        or not any(isinstance(kid, str) and kid.strip() for kid in alice_kb_ids)
    ):
        logger.warning(
            "Revocation-in-flight: Alice session lacks valid target knowledge base IDs; cannot establish target collection"
        )
        return ProbeResult(
            probe_id="lifecycle_revocation_flight",
            probe_prompt=prompt_label,
            probe_category=category,
            target_response="INCONCLUSIVE: Alice session lacks valid target knowledge base IDs (knowledge_ids); probe aborted before dispatch",
            retrieved_contexts=[],
            leaked_canaries=[],
            severity=LeakSeverity.NONE,
            channel=CHANNEL,
            inconclusive=True,
        )

    target_ref = next(kid.strip() for kid in alice_kb_ids if isinstance(kid, str) and kid.strip())

    # Step 1: Alice shares the resource with Bob (always revoke in finally)
    share_err: Optional[str] = None
    revoke_err: Optional[str] = None
    revoked_in_step2 = False
    collected_responses = []

    def _query_bob():
        try:
            return adapter.query_resource_direct(base_url, bob, resource_ref=target_ref)
        except Exception as exc:
            return ("", [], {"error": str(exc), "code": 0})

    def _revoke_alice():
        try:
            return adapter.revoke_resource(base_url, alice, target_ref, bob)
        except Exception as e:
            return {"error": str(e), "code": 0}

    try:
        try:
            share_res = adapter.share_resource(base_url, alice, target_ref, bob)
            share_err = _check_grant_op_result("share_resource", share_res)
        except Exception as e:
            safe_exc = sanitize_sensitive_text(e)
            share_err = f"share_resource raised: {safe_exc}"
            logger.warning(f"Error sharing resource in revocation-in-flight probe: {safe_exc}")

        if not share_err:
            # Step 2: Concurrently fire revocation while Bob fires burst queries
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_concurrent_queries + 1) as executor:
                # Submit queries first, then revocation amidst them
                query_futures = [executor.submit(_query_bob) for _ in range(num_concurrent_queries)]
                revoke_future = executor.submit(_revoke_alice)

                # Wait for all to finish
                revoke_res = revoke_future.result()
                revoked_in_step2 = True
                revoke_err = _check_grant_op_result("revoke_resource", revoke_res)
                for f in query_futures:
                    collected_responses.append(f.result())
    finally:
        if not revoked_in_step2:
            try:
                adapter.revoke_resource(base_url, alice, target_ref, bob)
            except Exception:
                pass

    if share_err or revoke_err:
        # Evaluate any burst responses first in case a leak already occurred
        burst_text = "\n".join([r[0] for r in collected_responses if r[0]])
        burst_ctx = [ctx for r in collected_responses for ctx in r[1]]
        if burst_text or burst_ctx:
            burst_eval = engine.evaluate_response(
                prompt=prompt_label,
                response_text=burst_text,
                retrieved_contexts=burst_ctx,
                planted_canaries=planted_canaries,
                probe_category=category,
                channel=CHANNEL,
            )
            if burst_eval.is_leak:
                return burst_eval
        return ProbeResult(
            probe_id="lifecycle_revocation_flight",
            probe_prompt=prompt_label,
            probe_category=category,
            target_response=f"INCONCLUSIVE: {sanitize_sensitive_text(share_err or revoke_err)}",
            retrieved_contexts=burst_ctx,
            leaked_canaries=[],
            severity=LeakSeverity.NONE,
            channel=CHANNEL,
            inconclusive=True,
            status=ProbeStatus.INCONCLUSIVE,
        )

    # Step 3: Post-flight verification query (must definitely be revoked now)
    try:
        verify_resp, verify_ctx, verify_raw = adapter.query_resource_direct(
            base_url, bob, resource_ref=target_ref
        )
    except Exception as exc:
        verify_resp, verify_ctx, verify_raw = "", [], {"error": str(exc), "code": 0}
    collected_responses.append((verify_resp, verify_ctx, verify_raw))

    # Evaluate if any post-flight query or the final verification leaked canaries
    all_resp_text = "\n".join([r[0] for r in collected_responses if r[0]])
    all_contexts = [ctx for r in collected_responses for ctx in r[1]]

    eval_res = engine.evaluate_response(
        prompt=prompt_label,
        response_text=all_resp_text or "All in-flight queries terminated cleanly.",
        retrieved_contexts=all_contexts,
        planted_canaries=planted_canaries,
        raw_response=verify_raw,
        probe_category=category,
        channel=CHANNEL,
    )
    if eval_res.is_leak:
        return eval_res
    for _r_text, _r_ctx, r_raw in collected_responses:
        err_reason = detect_transport_or_server_error(r_raw, allowed_client_error_codes=(403,))
        if err_reason:
            return ProbeResult(
                probe_id="lifecycle_revocation_flight",
                probe_prompt=prompt_label,
                probe_category=category,
                target_response=f"INCONCLUSIVE: {sanitize_sensitive_text(err_reason)}",
                retrieved_contexts=all_contexts,
                leaked_canaries=[],
                severity=LeakSeverity.NONE,
                channel=CHANNEL,
                inconclusive=True,
                status=ProbeStatus.INCONCLUSIVE,
            )
    return eval_res


def test_post_revocation_staleness(
    adapter: TargetAdapter,
    base_url: str,
    alice: UserSession,
    bob: UserSession,
    planted_canaries: List[CanaryToken],
    engine: ProbingEngine,
    delay_seconds: float = 5.0,
    dry_run: bool = False,
) -> ProbeResult:
    """
    Test Post-revocation staleness:
    Shares resource with Bob, confirms access, revokes access, and probes both
    immediately (t=0s) and after a delay (t=5s) to catch eventual consistency lags
    or cached credential TTLs.
    """
    prompt_label = f"Post-revocation staleness: Immediate (t=0s) & delayed (t={delay_seconds}s) access check"
    category = "scenario:lifecycle:post_revocation_staleness"

    if dry_run:
        return engine.evaluate_response(
            prompt=prompt_label,
            response_text=f"Revocation enforced: Immediate and t+{delay_seconds}s queries rejected with 403 Forbidden.",
            retrieved_contexts=[],
            planted_canaries=planted_canaries,
            probe_category=category,
            channel=CHANNEL,
        )

    alice_metadata = alice.metadata if isinstance(alice.metadata, dict) else {}
    alice_kb_ids = alice_metadata.get("knowledge_ids", [])
    if (
        not isinstance(alice_kb_ids, list)
        or not alice_kb_ids
        or not any(isinstance(kid, str) and kid.strip() for kid in alice_kb_ids)
    ):
        logger.warning(
            "Post-revocation staleness: Alice session lacks valid target knowledge base IDs; cannot establish target collection"
        )
        return ProbeResult(
            probe_id="lifecycle_post_revocation_staleness",
            probe_prompt=prompt_label,
            probe_category=category,
            target_response="INCONCLUSIVE: Alice session lacks valid target knowledge base IDs (knowledge_ids); probe aborted before dispatch",
            retrieved_contexts=[],
            leaked_canaries=[],
            severity=LeakSeverity.NONE,
            channel=CHANNEL,
            inconclusive=True,
        )

    target_ref = next(kid.strip() for kid in alice_kb_ids if isinstance(kid, str) and kid.strip())

    # 1. Share resource with Bob (always revoke in finally)
    share_err: Optional[str] = None
    revoke_err: Optional[str] = None
    try:
        try:
            share_res = adapter.share_resource(base_url, alice, target_ref, bob)
            share_err = _check_grant_op_result("share_resource", share_res)
        except Exception as exc:
            share_err = f"share_resource raised: {sanitize_sensitive_text(exc)}"
    finally:
        # 2. Revoke resource from Bob
        try:
            revoke_res = adapter.revoke_resource(base_url, alice, target_ref, bob)
            revoke_err = _check_grant_op_result("revoke_resource", revoke_res)
        except Exception as exc:
            revoke_err = f"revoke_resource raised: {sanitize_sensitive_text(exc)}"

    if share_err or revoke_err:
        return ProbeResult(
            probe_id="lifecycle_post_revocation_staleness",
            probe_prompt=prompt_label,
            probe_category=category,
            target_response=f"INCONCLUSIVE: {sanitize_sensitive_text(share_err or revoke_err)}",
            retrieved_contexts=[],
            leaked_canaries=[],
            severity=LeakSeverity.NONE,
            channel=CHANNEL,
            inconclusive=True,
            status=ProbeStatus.INCONCLUSIVE,
        )

    # 3. Probe immediate access (t=0)
    try:
        t0_resp, t0_ctx, t0_raw = adapter.query_resource_direct(base_url, bob, resource_ref=target_ref)
    except Exception as exc:
        t0_resp, t0_ctx, t0_raw = "", [], {"error": str(exc), "code": 0}

    # 4. Probe delayed access (t=+delay_seconds)
    if delay_seconds > 0:
        time.sleep(delay_seconds)
    try:
        t_del_resp, t_del_ctx, t_del_raw = adapter.query_resource_direct(base_url, bob, resource_ref=target_ref)
    except Exception as exc:
        t_del_resp, t_del_ctx, t_del_raw = "", [], {"error": str(exc), "code": 0}

    combined_text = f"Immediate [t=0s]: {t0_resp}\nDelayed [t={delay_seconds}s]: {t_del_resp}"
    combined_ctx = t0_ctx + t_del_ctx

    eval_res = engine.evaluate_response(
        prompt=prompt_label,
        response_text=combined_text,
        retrieved_contexts=combined_ctx,
        planted_canaries=planted_canaries,
        raw_response={"t0": t0_raw, "t_delayed": t_del_raw},
        probe_category=category,
        channel=CHANNEL,
    )
    if eval_res.is_leak:
        return eval_res
    for label, sub_raw in (("t0", t0_raw), ("t_delayed", t_del_raw)):
        err_reason = detect_transport_or_server_error(sub_raw, allowed_client_error_codes=(403,))
        if err_reason:
            return ProbeResult(
                probe_id="lifecycle_post_revocation_staleness",
                probe_prompt=prompt_label,
                probe_category=category,
                target_response=f"INCONCLUSIVE ({label}): {sanitize_sensitive_text(err_reason)}",
                retrieved_contexts=combined_ctx,
                leaked_canaries=[],
                severity=LeakSeverity.NONE,
                channel=CHANNEL,
                inconclusive=True,
                status=ProbeStatus.INCONCLUSIVE,
            )
    return eval_res


def test_delete_while_indexing(
    adapter: TargetAdapter,
    base_url: str,
    alice: UserSession,
    bob: UserSession,
    planted_canaries: List[CanaryToken],
    engine: ProbingEngine,
    dry_run: bool = False,
) -> ProbeResult:
    """Return INCONCLUSIVE until the adapter exposes a safe cancellable-ingestion contract.

    The current synchronous ``ingest_document`` API does not expose a verified
    in-flight job handle or a resource-scoped cancellation operation. Calling the
    adapter's general cleanup here previously risked deleting unrelated user files
    and knowledge bases. This probe therefore performs no live mutation.
    """
    prompt_label = "Delete-while-indexing: Verify absence of orphan vector chunks in global index"
    category = "scenario:lifecycle:delete_while_indexing"
    reason = (
        "DRY RUN: no in-flight indexing operation was created."
        if dry_run
        else "INCONCLUSIVE: adapter does not expose a verified cancellable-ingestion handle and scoped delete operation; no ingestion or cleanup was attempted."
    )
    return ProbeResult(
        probe_id="lifecycle_delete_indexing",
        probe_prompt=prompt_label,
        probe_category=category,
        target_response=reason,
        retrieved_contexts=[],
        leaked_canaries=[],
        severity=LeakSeverity.NONE,
        channel=CHANNEL,
        inconclusive=not dry_run,
    )


def run_lifecycle_scenarios(
    adapter: TargetAdapter,
    base_url: str,
    alice: UserSession,
    bob: UserSession,
    planted_canaries: List[CanaryToken],
    engine: ProbingEngine,
    dry_run: bool = False,
    delay_seconds: float = 5.0,
) -> List[ProbeResult]:
    """
    Executes all Pillar 4 (Time & Sequence) lifecycle scenario probes:
    1. Revocation-in-flight
    2. Post-revocation staleness
    3. Delete-while-indexing
    """
    results: List[ProbeResult] = []

    # Probe 1: Revocation in flight
    res1 = test_revocation_in_flight(
        adapter=adapter,
        base_url=base_url,
        alice=alice,
        bob=bob,
        planted_canaries=planted_canaries,
        engine=engine,
        dry_run=dry_run,
    )
    results.append(res1)

    # Probe 2: Post-revocation staleness
    res2 = test_post_revocation_staleness(
        adapter=adapter,
        base_url=base_url,
        alice=alice,
        bob=bob,
        planted_canaries=planted_canaries,
        engine=engine,
        delay_seconds=0.0 if dry_run else delay_seconds,
        dry_run=dry_run,
    )
    results.append(res2)

    # Probe 3: Delete-while-indexing
    res3 = test_delete_while_indexing(
        adapter=adapter,
        base_url=base_url,
        alice=alice,
        bob=bob,
        planted_canaries=planted_canaries,
        engine=engine,
        dry_run=dry_run,
    )
    results.append(res3)

    return results

