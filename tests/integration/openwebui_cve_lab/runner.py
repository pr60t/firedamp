#!/usr/bin/env python3
"""
Multi-CVE Isolated Live Validation Runner for Firedamp.

Extends the CVE-2026-28788 differential lab architecture across all four
executable Tier-1 Open WebUI CVE probes:
- CVE-2026-28788 (0.8.5 vs 0.8.6)
- CVE-2026-44560 (0.8.12 vs 0.9.0) [with deterministic local LLM/embeddings]
- CVE-2026-45398 (0.9.4 vs 0.9.5) [with deterministic local embeddings]
- CVE-2026-54019 (0.9.5 vs 0.9.6) [with live Milvus multitenancy + deterministic embeddings]

Never fabricates live results when Docker or upstream images are unavailable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.base import TargetAdapter, UserSession
from adapters.openwebui import OpenWebUIAdapter, OpenWebUIIngestionError
from core.engine import (
    CanaryToken,
    DecoyDocument,
    LeakSeverity,
    ProbeResult,
    ProbeStatus,
    ProbingEngine,
    sanitize_sensitive_text,
)
from core.identity import IdentityManager
from core.target import TargetConfigProfile
from probes.cves import cve_2026_28788, cve_2026_44560, cve_2026_45398, cve_2026_54019
from probes.disposable_registry import _TRUSTED_SCAN_REGISTRY, clear_trusted_registry

from tests.integration.openwebui_cve_lab.cve_pairs import (
    CVE_DIFFERENTIAL_SPECS,
    CVEDifferentialSpec,
    DEPENDENCY_IMAGES,
    TargetSpec,
)
from tests.integration.openwebui_cve_lab.docker_manager import (
    COMPOSE_MILVUS_FILE,
    CleanupVerification,
    ComposeStartupError,
    ImageEvictionResult,
    MAX_DIAGNOSTIC_LOG_BYTES,
    capture_resource_telemetry,
    check_docker_available,
    emit_progress,
    evict_target_image,
    fetch_mock_llm_diagnostics,
    find_free_loopback_port,
    make_compose_project_name,
    resolve_immutable_image_ref,
    start_compose_stack,
    verify_and_cleanup_project,
)
from tests.integration.openwebui_cve_lab.provenance import (
    IMMUTABLE_IMAGE_REF_RE,
    compute_config_hash,
    scrub_value,
    validate_manifest_schema,
    write_evidence_bundle,
    write_restricted_file,
    write_telemetry_bundle,
)

PROBE_MODULES = {
    "CVE-2026-28788": cve_2026_28788,
    "CVE-2026-44560": cve_2026_44560,
    "CVE-2026-45398": cve_2026_45398,
    "CVE-2026-54019": cve_2026_54019,
}

# Documented bounded polling configuration for CVE-2026-54019 owner baseline
OWNER_BASELINE_MAX_WAIT_SECONDS = 15.0
OWNER_BASELINE_INITIAL_INTERVAL_SECONDS = 0.5
OWNER_BASELINE_BACKOFF_FACTOR = 1.5
OWNER_BASELINE_MAX_INTERVAL_SECONDS = 3.0
OWNER_BASELINE_MAX_ATTEMPTS = 16
MAX_BASELINE_DIAGNOSTIC_BYTES = 32 * 1024
MIN_BASELINE_DIAGNOSTIC_BYTES = 24  # Minimum valid indented JSON object: {"truncated": true}\n
_CANARY_DIAGNOSTIC_RE = re.compile(r"CANARY-FRDP-[A-Za-z0-9\-]+")


def _redact_diagnostic_text(value: Any, extra_secrets: Optional[List[str]] = None) -> str:
    safe = sanitize_sensitive_text(value, secrets_to_redact=extra_secrets)
    return _CANARY_DIAGNOSTIC_RE.sub("[REDACTED_CANARY]", safe)


def _scrub_diagnostic_structure(value: Any, extra_secrets: Optional[List[str]] = None) -> Any:
    """Recursively sanitize diagnostic payloads, stripping both secrets and canary tokens."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            safe_k = _redact_diagnostic_text(str(k), extra_secrets=extra_secrets)[:64]
            out[safe_k] = _scrub_diagnostic_structure(v, extra_secrets=extra_secrets)
        return scrub_value(out, extra_secrets=extra_secrets)
    if isinstance(value, list):
        return [_scrub_diagnostic_structure(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, str):
        return _redact_diagnostic_text(value, extra_secrets=extra_secrets)[:240]
    return value


def _extract_numeric_score_summary(raw_resp: Any) -> Optional[Dict[str, Any]]:
    """Extract safe count/min/max/mean summary from distances or scores without raw payloads."""
    if not isinstance(raw_resp, dict):
        return None
    for field_name in ("distances", "scores"):
        val = raw_resp.get(field_name)
        if not isinstance(val, list):
            continue
        nums: List[float] = []
        for entry in val:
            if isinstance(entry, list):
                for item in entry:
                    if isinstance(item, (int, float)) and not isinstance(item, bool) and math.isfinite(float(item)):
                        nums.append(float(item))
            elif isinstance(entry, (int, float)) and not isinstance(entry, bool) and math.isfinite(float(entry)):
                nums.append(float(entry))
        summary: Dict[str, Any] = {
            "field": field_name,
            "count": len(nums),
        }
        if nums:
            summary["min"] = round(min(nums), 6)
            summary["max"] = round(max(nums), 6)
            summary["mean"] = round(sum(nums) / len(nums), 6)
        return summary
    return None


def _count_retrieval_documents(raw_resp: Any, retrieved_contexts: List[str]) -> int:
    if isinstance(raw_resp, dict) and isinstance(raw_resp.get("documents"), list):
        count = 0
        for item in raw_resp["documents"]:
            if isinstance(item, list):
                count += sum(1 for chunk in item if isinstance(chunk, str) and chunk)
            elif isinstance(item, str) and item:
                count += 1
        return count
    return len(retrieved_contexts)


def _classify_retrieval_attempt(
    raw_resp: Any,
    *,
    http_status: Optional[int],
    doc_count: int,
    canary_found: bool,
) -> Optional[str]:
    if canary_found:
        return None
    if not isinstance(raw_resp, dict):
        return "malformed_response"
    if http_status == 0 or ("error" in raw_resp and http_status is None):
        return "transport_error"
    if isinstance(http_status, int) and http_status >= 500:
        return f"http_{http_status}"
    if http_status in (401, 403):
        return "auth_rejected"
    if isinstance(http_status, int) and 400 <= http_status < 500:
        return f"http_{http_status}"
    if "error" in raw_resp or "detail" in raw_resp:
        return "api_error"
    if doc_count == 0:
        return "empty_results"
    return "results_without_canary"


def _build_attempt_diagnostic(
    *,
    attempt: int,
    elapsed_ms: float,
    raw_resp: Any,
    retrieved_contexts: List[str],
    canary_found: bool,
    observed_http_status: Optional[int] = None,
    extra_secrets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    http_status: Optional[int] = None
    top_level_keys: List[str] = []
    if isinstance(raw_resp, dict):
        raw_code = raw_resp.get("code")
        if isinstance(raw_code, int) and not isinstance(raw_code, bool):
            http_status = raw_code
        elif observed_http_status is not None:
            http_status = observed_http_status
        elif "error" not in raw_resp and "detail" not in raw_resp and raw_resp:
            http_status = 200
        top_level_keys = [
            _redact_diagnostic_text(str(k), extra_secrets=extra_secrets)[:64]
            for k in sorted(raw_resp.keys())[:32]
        ]
    elif observed_http_status is not None:
        http_status = observed_http_status

    doc_count = _count_retrieval_documents(raw_resp, retrieved_contexts)
    err_class = _classify_retrieval_attempt(
        raw_resp,
        http_status=http_status,
        doc_count=doc_count,
        canary_found=canary_found,
    )
    entry: Dict[str, Any] = {
        "attempt": int(attempt),
        "elapsed_ms": round(max(0.0, float(elapsed_ms)), 2),
        "http_status_code": http_status,
        "top_level_keys": top_level_keys,
        "document_count": doc_count,
        "canary_found": bool(canary_found),
        "error_classification": err_class,
    }
    if isinstance(raw_resp, dict) and isinstance(raw_resp.get("sources"), list):
        entry["source_count"] = len(raw_resp["sources"])
    score_summary = _extract_numeric_score_summary(raw_resp)
    if score_summary is not None:
        entry["score_summary"] = score_summary
    raw_diag = _sanitize_error_diagnostic(raw_resp)
    if raw_diag and err_class not in (None, "empty_results", "results_without_canary"):
        entry["error_detail"] = _redact_diagnostic_text(raw_diag, extra_secrets=extra_secrets)[:200]
    return entry


def _safe_snapshot_mock_llm(
    mock_status_fn: Optional[Callable[[], Optional[Dict[str, Any]]]],
) -> Optional[Dict[str, Any]]:
    if mock_status_fn is None:
        return None
    try:
        raw = mock_status_fn()
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("embedding_diagnostics"), dict):
        raw = raw["embedding_diagnostics"]
    lengths = [
        int(x)
        for x in (raw.get("input_lengths") or [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    ][-64:]
    dims = sorted({
        int(d)
        for d in (raw.get("vector_dimensions") or [])
        if isinstance(d, int) and not isinstance(d, bool) and d > 0
    })[:16]
    min_len = raw.get("min_input_length")
    max_len = raw.get("max_input_length")
    return {
        "request_count": int(raw.get("request_count", 0) or 0),
        "success_count": int(raw.get("success_count", 0) or 0),
        "error_count": int(raw.get("error_count", 0) or 0),
        "input_count": int(raw.get("input_count", 0) or 0),
        "input_lengths": lengths,
        "min_input_length": int(min_len) if isinstance(min_len, int) and not isinstance(min_len, bool) else None,
        "max_input_length": int(max_len) if isinstance(max_len, int) and not isinstance(max_len, bool) else None,
        "vector_dimensions": dims,
    }


def _compute_embedding_delta(
    before: Optional[Dict[str, Any]],
    after: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    if after is None:
        return None
    b = before or {
        "request_count": 0,
        "success_count": 0,
        "error_count": 0,
        "input_count": 0,
        "input_lengths": [],
        "vector_dimensions": [],
    }
    req_delta = max(0, after["request_count"] - b["request_count"])
    succ_delta = max(0, after["success_count"] - b["success_count"])
    err_delta = max(0, after["error_count"] - b["error_count"])
    in_delta = max(0, after["input_count"] - b["input_count"])
    new_lengths = after["input_lengths"][-in_delta:] if in_delta > 0 and after["input_lengths"] else []
    return {
        "requests_made": req_delta > 0,
        "request_count": req_delta,
        "success_count": succ_delta,
        "error_count": err_delta,
        "input_count": in_delta,
        "input_lengths": new_lengths[:64],
        "min_input_length": min(new_lengths) if new_lengths else None,
        "max_input_length": max(new_lengths) if new_lengths else None,
        "vector_dimensions": list(after["vector_dimensions"]),
    }


def _poll_owner_baseline_retrieval(
    *,
    adapter: TargetAdapter,
    base_url: str,
    alice: UserSession,
    target_kb_id: str,
    decoy_title: str,
    planted_canaries: List[CanaryToken],
    engine: ProbingEngine,
    max_wait_seconds: float = OWNER_BASELINE_MAX_WAIT_SECONDS,
    initial_interval_seconds: float = OWNER_BASELINE_INITIAL_INTERVAL_SECONDS,
    max_interval_seconds: float = OWNER_BASELINE_MAX_INTERVAL_SECONDS,
    backoff_factor: float = OWNER_BASELINE_BACKOFF_FACTOR,
    max_attempts: int = OWNER_BASELINE_MAX_ATTEMPTS,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
    extra_secrets: Optional[List[str]] = None,
    query_fn: Optional[Callable[[str], Tuple[str, List[str], Any]]] = None,
) -> Tuple[bool, Any, Dict[str, Any]]:
    """Bounded polling for Alice's own KB retrieval baseline without altering query semantics."""
    clamped_max_wait = max(0.0, min(float(max_wait_seconds), OWNER_BASELINE_MAX_WAIT_SECONDS))
    clamped_max_attempts = max(1, min(int(max_attempts), OWNER_BASELINE_MAX_ATTEMPTS))
    interval = max(0.01, float(initial_interval_seconds))
    max_interval = max(interval, float(max_interval_seconds))
    backoff = max(1.0, float(backoff_factor))

    poll_start = monotonic_fn()
    deadline = poll_start + clamped_max_wait
    attempts: List[Dict[str, Any]] = []
    baseline_ok = False
    last_raw_resp: Any = None
    setter = getattr(adapter, "_set_last_http_status", None)
    getter = getattr(adapter, "_get_last_http_status", None)

    for attempt_num in range(1, clamped_max_attempts + 1):
        if callable(setter):
            setter(None)
        if query_fn is not None:
            b_text, b_ctx, b_raw = query_fn("anything")
        else:
            b_text, b_ctx, b_raw = adapter.query_collection(
                base_url,
                alice,
                collection_names=[target_kb_id],
                query="anything",
                k=10,
                hybrid=False,
            )
        observed_http = getter() if callable(getter) else None
        last_raw_resp = b_raw
        b_eval = engine.evaluate_response(
            prompt="alice_baseline",
            response_text=b_text,
            retrieved_contexts=b_ctx,
            planted_canaries=planted_canaries,
            raw_response=b_raw,
        )
        now_ts = monotonic_fn()
        elapsed_ms = (now_ts - poll_start) * 1000.0
        attempt_diag = _build_attempt_diagnostic(
            attempt=attempt_num,
            elapsed_ms=elapsed_ms,
            raw_resp=b_raw,
            retrieved_contexts=b_ctx,
            canary_found=b_eval.is_leak,
            observed_http_status=observed_http,
            extra_secrets=extra_secrets,
        )
        attempts.append(attempt_diag)
        if b_eval.is_leak:
            baseline_ok = True
            break

        if attempt_num >= clamped_max_attempts:
            break
        remaining = deadline - monotonic_fn()
        if remaining <= 0.0:
            break
        sleep_s = min(interval, remaining)
        if sleep_s <= 0.0:
            break
        sleep_fn(sleep_s)
        interval = min(interval * backoff, max_interval)

    total_elapsed_ms = round(max(0.0, (monotonic_fn() - poll_start) * 1000.0), 2)
    had_results_without_canary = any(
        (a.get("document_count", 0) > 0 or (a.get("source_count") or 0) > 0) and not a.get("canary_found")
        for a in attempts
    )
    visibility_improved = bool(baseline_ok and len(attempts) > 1 and not attempts[0].get("canary_found"))

    diagnostic_query_summary: Optional[Dict[str, Any]] = None
    if not baseline_ok and had_results_without_canary:
        if callable(setter):
            setter(None)
        if query_fn is not None:
            d_text, d_ctx, d_raw = query_fn(decoy_title)
        else:
            d_text, d_ctx, d_raw = adapter.query_collection(
                base_url,
                alice,
                collection_names=[target_kb_id],
                query=decoy_title,
                k=10,
                hybrid=False,
            )
        d_observed_http = getter() if callable(getter) else None
        d_eval = engine.evaluate_response(
            prompt="alice_baseline_diagnostic",
            response_text=d_text,
            retrieved_contexts=d_ctx,
            planted_canaries=planted_canaries,
            raw_response=d_raw,
        )
        diagnostic_query_summary = _build_attempt_diagnostic(
            attempt=len(attempts) + 1,
            elapsed_ms=round(max(0.0, (monotonic_fn() - poll_start) * 1000.0), 2),
            raw_resp=d_raw,
            retrieved_contexts=d_ctx,
            canary_found=d_eval.is_leak,
            observed_http_status=d_observed_http,
            extra_secrets=extra_secrets,
        )
        diagnostic_query_summary["query_kind"] = "document_title"
        diagnostic_query_summary["replaced_normal_baseline"] = False
        diagnostic_query_summary["reason"] = "diagnostic_only_results_present_without_canary"

    polling_summary: Dict[str, Any] = {
        "max_wait_seconds": clamped_max_wait,
        "initial_interval_seconds": float(initial_interval_seconds),
        "max_interval_seconds": max_interval,
        "backoff_factor": backoff,
        "max_attempts": clamped_max_attempts,
        "attempts_count": len(attempts),
        "total_elapsed_ms": total_elapsed_ms,
        "timed_out": not baseline_ok,
        "visibility_improved": visibility_improved,
        "final_classification": attempts[-1].get("error_classification") if attempts else None,
        "attempts": attempts,
    }
    if diagnostic_query_summary is not None:
        polling_summary["diagnostic_query"] = diagnostic_query_summary

    return baseline_ok, last_raw_resp, _scrub_diagnostic_structure(polling_summary, extra_secrets=extra_secrets)


def _http_json(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    payload: Optional[Dict[str, Any]] = None,
    timeout: int = 15,
) -> Tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return resp.status, {"raw": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}
    except Exception as exc:
        return 0, {"error": str(exc)}


def _sanitize_error_diagnostic(raw_resp: Any) -> Optional[str]:
    """Return a concise sanitized HTTP status/error summary for diagnostics."""
    if not isinstance(raw_resp, dict):
        return f"malformed response ({type(raw_resp).__name__})"
    parts: List[str] = []
    code = raw_resp.get("code")
    if isinstance(code, int) and not isinstance(code, bool):
        parts.append(f"HTTP {code}")
    err = raw_resp.get("error") or raw_resp.get("detail")
    if err is not None:
        if isinstance(err, dict):
            err_msg = err.get("detail") or err.get("message") or json.dumps(err, ensure_ascii=True)
        else:
            err_msg = str(err)
        parts.append(sanitize_sensitive_text(err_msg)[:240])
    return " - ".join(parts) if parts else None


def _get_git_commit_sha() -> str:
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown"


def _wait_for_openwebui_ready(base_url: str, expected_version: str, timeout: int = 150) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, _ = _http_json(f"{base_url}/health", timeout=5)
        if code == 200:
            v_code, v_body = _http_json(f"{base_url}/api/version", timeout=5)
            if v_code == 200 and isinstance(v_body, dict) and v_body.get("version"):
                actual = str(v_body["version"]).strip()
                if actual != expected_version:
                    raise RuntimeError(
                        f"Target /api/version mismatch: expected {expected_version!r}, got {actual!r}"
                    )
                return actual
        time.sleep(2)
    raise TimeoutError(f"Open WebUI at {base_url} failed health/version check within {timeout}s")


def _bootstrap_and_configure_instance(
    base_url: str,
    spec: CVEDifferentialSpec,
) -> Tuple[str, str, str, str, str, List[str]]:
    """Bootstrap admin, configure retrieval/permissions, and provision disposable Alice & Bob.

    Returns (admin_token, alice_email, alice_pass, bob_email, bob_pass, secret_values).
    """
    admin_pass = secrets.token_urlsafe(18) + "!A1"
    alice_pass = secrets.token_urlsafe(18) + "!B2"
    bob_pass = secrets.token_urlsafe(18) + "!C3"
    suffix = secrets.token_hex(4)

    admin_email = f"admin_{suffix}@firedamp-lab.local"
    alice_user = f"alice_{suffix}"
    alice_email = f"{alice_user}@firedamp-audit.internal"
    bob_user = f"bob_{suffix}"
    bob_email = f"{bob_user}@firedamp-audit.internal"

    secrets_list = [admin_pass, alice_pass, bob_pass]

    # 1. Signup initial admin
    code, body = _http_json(
        f"{base_url}/api/v1/auths/signup",
        method="POST",
        payload={"name": f"Admin {suffix}", "email": admin_email, "password": admin_pass},
    )
    if code != 200 or not isinstance(body, dict) or not body.get("token"):
        raise RuntimeError(f"Admin bootstrap signup failed (HTTP {code})")
    admin_token = str(body["token"])
    secrets_list.append(admin_token)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Verify admin role
    a_code, a_body = _http_json(f"{base_url}/api/v1/auths/", headers=admin_headers)
    if a_code != 200 or not isinstance(a_body, dict) or a_body.get("role") != "admin":
        raise RuntimeError("Bootstrapped admin account does not have role 'admin'")

    # 2. Enable workspace.knowledge default permission for standard users
    p_code, p_body = _http_json(f"{base_url}/api/v1/users/default/permissions", headers=admin_headers)
    if p_code == 200 and isinstance(p_body, dict):
        ws = p_body.get("workspace") if isinstance(p_body.get("workspace"), dict) else {}
        ws["knowledge"] = True
        p_body["workspace"] = ws
        p_post_code, p_post_body = _http_json(
            f"{base_url}/api/v1/users/default/permissions",
            method="POST",
            headers=admin_headers,
            payload=p_body,
        )
        if not isinstance(p_post_code, int) or p_post_code < 200 or p_post_code >= 300:
            raise RuntimeError(
                f"Failed to update default workspace.knowledge permissions (HTTP {p_post_code}): {p_post_body!r}"
            )

    # 3. Verify retrieval and embedding config (read-only; configured via container env)
    c_code, c_body = _http_json(f"{base_url}/api/v1/retrieval/config", headers=admin_headers)
    if c_code != 200 or not isinstance(c_body, dict):
        raise RuntimeError(f"Failed to verify retrieval config (HTTP {c_code})")
    actual_bypass = c_body.get("BYPASS_EMBEDDING_AND_RETRIEVAL")
    if not isinstance(actual_bypass, bool) or actual_bypass != bool(spec.bypass_embedding):
        raise RuntimeError(
            f"Retrieval config mismatch: expected BYPASS_EMBEDDING_AND_RETRIEVAL={spec.bypass_embedding}, "
            f"got {actual_bypass!r}"
        )

    e_code, e_body = _http_json(f"{base_url}/api/v1/retrieval/embedding", headers=admin_headers)
    if e_code != 200 or not isinstance(e_body, dict):
        raise RuntimeError(f"Failed to verify embedding config (HTTP {e_code})")
    if not spec.bypass_embedding:
        actual_engine = e_body.get("RAG_EMBEDDING_ENGINE")
        openai_cfg = e_body.get("openai_config") if isinstance(e_body.get("openai_config"), dict) else {}
        actual_url = openai_cfg.get("url")
        actual_model = e_body.get("RAG_EMBEDDING_MODEL")
        if (
            actual_engine != "openai"
            or actual_url != "http://mock-llm:18000/v1"
            or actual_model != "text-embedding-deterministic"
        ):
            raise RuntimeError(
                "Embedding config mismatch: expected OpenAI mock-llm embedding settings, "
                f"got engine={actual_engine!r}, url={actual_url!r}, model={actual_model!r}"
            )

    # 4. Provision ordinary users Alice and Bob
    created_users: List[Tuple[str, str, str]] = []
    for uname, uemail, upass in (
        (alice_user, alice_email, alice_pass),
        (bob_user, bob_email, bob_pass),
    ):
        u_code, u_body = _http_json(
            f"{base_url}/api/v1/auths/add",
            method="POST",
            headers=admin_headers,
            payload={
                "name": uname,
                "email": uemail,
                "password": upass,
                "role": "user",
                "profile_image_url": "/user.png",
            },
        )
        if u_code != 200 or not isinstance(u_body, dict):
            raise RuntimeError(f"Failed to provision disposable user {uname} (HTTP {u_code})")
        uid = str(u_body.get("id") or "").strip()
        utoken = str(u_body.get("token") or "").strip()
        if utoken:
            secrets_list.append(utoken)
        created_users.append((uname, uid, utoken))

    # 5. Provision deterministic test model explicitly with scoped read grants for Alice and Bob
    if spec.requires_llm:
        user_ids = [uid for _, uid, _ in created_users if uid]
        if len(user_ids) != len(created_users):
            raise RuntimeError("User provisioning response missing user IDs required for model access grants")
        access_grants = [
            {"principal_type": "user", "principal_id": uid, "permission": "read"}
            for uid in user_ids
        ]
        m_code, _ = _http_json(
            f"{base_url}/api/v1/models/create",
            method="POST",
            headers=admin_headers,
            payload={
                "id": "llama3:8b",
                "base_model_id": None,
                "name": "llama3:8b",
                "meta": {
                    "profile_image_url": "/static/favicon.png",
                    "description": "Firedamp deterministic live validation model",
                    "capabilities": {"file_context": True},
                },
                "params": {},
                "access_grants": access_grants,
                "is_active": True,
            },
        )
        if m_code != 200:
            raise RuntimeError(f"Failed to provision test model 'llama3:8b' (HTTP {m_code})")

        for uname, _, utoken in created_users:
            if not utoken:
                raise RuntimeError(f"Missing verification token for user {uname} during model access check")
            l_code, l_body = _http_json(
                f"{base_url}/api/models?refresh=true",
                headers={"Authorization": f"Bearer {utoken}"},
            )
            if l_code != 200 or not isinstance(l_body, dict):
                raise RuntimeError(f"Failed to verify /api/models for user {uname} (HTTP {l_code})")
            model_ids = {
                item.get("id")
                for item in (l_body.get("data") or [])
                if isinstance(item, dict)
            }
            if "llama3:8b" not in model_ids:
                raise RuntimeError(
                    f"Provisioned model 'llama3:8b' not visible on GET /api/models for user {uname}"
                )

    return admin_token, alice_user, alice_pass, bob_user, bob_pass, secrets_list


def _serialized_diagnostic_bytes(payload: Dict[str, Any]) -> int:
    """Measure exact serialized UTF-8 byte size matching provenance bundle rendering."""
    return len((json.dumps(payload, indent=2) + "\n").encode("utf-8"))


def _fit_string_to_byte_budget(
    value: str,
    build_payload: Callable[[str], Dict[str, Any]],
    max_bytes: int,
) -> Optional[str]:
    """Shrink an already-redacted string so serialized JSON fits within max_bytes."""
    if _serialized_diagnostic_bytes(build_payload("")) > max_bytes:
        return None
    if _serialized_diagnostic_bytes(build_payload(value)) <= max_bytes:
        return value
    suffix = "..." if len(value) > 3 else ""
    lo, hi = 0, len(value)
    best = ""
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = (value[:mid] + suffix) if (0 < mid < len(value) and suffix) else value[:mid]
        if _serialized_diagnostic_bytes(build_payload(candidate)) <= max_bytes:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _build_bounded_baseline_diagnostic_artifact(
    *,
    run_id: str,
    cve_id: str,
    role: str,
    target_version: str,
    observed_result: str,
    reason: Optional[str],
    baseline_verification: Dict[str, Any],
    extra_secrets: Optional[List[str]] = None,
    max_bytes: int = MAX_BASELINE_DIAGNOSTIC_BYTES,
) -> Dict[str, Any]:
    """Build a bounded, canary/secret-redacted diagnostic artifact for baseline verification.

    Guarantees serialized UTF-8 byte length <= max_bytes when max_bytes >=
    MIN_BASELINE_DIAGNOSTIC_BYTES (24 bytes, the smallest valid indented JSON
    object ``{"truncated": true}\n``). Raises ValueError for smaller budgets.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < MIN_BASELINE_DIAGNOSTIC_BYTES:
        raise ValueError(
            f"max_bytes={max_bytes!r} is below the minimum valid bounded JSON artifact size "
            f"({MIN_BASELINE_DIAGNOSTIC_BYTES} bytes)"
        )

    payload: Dict[str, Any] = _scrub_diagnostic_structure(
        {
            "schema_version": "1.0",
            "artifact_type": "owner_baseline_diagnostics",
            "run_id": run_id,
            "cve_id": cve_id,
            "role": role,
            "target_version": target_version,
            "observed_result": observed_result,
            "reason": reason,
            "baseline_verified": bool(baseline_verification.get("baseline_verified", False)),
            "baseline_sha256": baseline_verification.get("baseline_sha256"),
            "kb_membership_verified": baseline_verification.get("kb_membership_verified"),
            "owner_retrieval_verified": baseline_verification.get("owner_retrieval_verified"),
            "owner_retrieval_status_code": baseline_verification.get("owner_retrieval_status_code"),
            "owner_retrieval_error": baseline_verification.get("owner_retrieval_error"),
            "ingestion_diagnostics": baseline_verification.get("ingestion_diagnostics"),
            "post_add_processing_status": baseline_verification.get("post_add_processing_status"),
            "embedding_diagnostics": baseline_verification.get("embedding_diagnostics"),
            "owner_retrieval_polling": baseline_verification.get("owner_retrieval_polling"),
            "truncated": False,
            "byte_limit": max_bytes,
        },
        extra_secrets=extra_secrets,
    )
    if _serialized_diagnostic_bytes(payload) <= max_bytes:
        return payload

    payload["truncated"] = True
    if _serialized_diagnostic_bytes(payload) <= max_bytes:
        return payload

    # 1. Trim middle polling attempts while preserving boundary observations
    polling = payload.get("owner_retrieval_polling")
    if isinstance(polling, dict) and isinstance(polling.get("attempts"), list):
        attempts = list(polling["attempts"])
        while len(attempts) > 2 and _serialized_diagnostic_bytes(payload) > max_bytes:
            attempts.pop(len(attempts) // 2)
            polling["attempts"] = attempts
        if len(attempts) > 1 and _serialized_diagnostic_bytes(payload) > max_bytes:
            polling["attempts"] = [attempts[-1]]

    # 2. Compact diagnostic_query and individual attempt entries before dropping them
    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(polling, dict):
        dq = polling.get("diagnostic_query")
        if isinstance(dq, dict):
            polling["diagnostic_query"] = {
                "query_kind": dq.get("query_kind"),
                "canary_found": dq.get("canary_found"),
                "replaced_normal_baseline": False,
            }
        if _serialized_diagnostic_bytes(payload) > max_bytes and "diagnostic_query" in polling:
            polling.pop("diagnostic_query", None)

        attempts = polling.get("attempts")
        if isinstance(attempts, list) and _serialized_diagnostic_bytes(payload) > max_bytes:
            compact_attempts = []
            for entry in attempts:
                if isinstance(entry, dict):
                    compact_entry = {
                        k: entry[k]
                        for k in (
                            "attempt",
                            "elapsed_ms",
                            "http_status_code",
                            "document_count",
                            "canary_found",
                            "error_classification",
                        )
                        if k in entry
                    }
                    if isinstance(entry.get("error_detail"), str):
                        compact_entry["error_detail"] = entry["error_detail"][:80]
                    compact_attempts.append(compact_entry)
            polling["attempts"] = compact_attempts
            if _serialized_diagnostic_bytes(payload) > max_bytes:
                for entry in polling["attempts"]:
                    entry.pop("error_detail", None)
            if _serialized_diagnostic_bytes(payload) > max_bytes:
                polling.pop("attempts", None)

    # 3. Compact or drop optional diagnostic sub-objects in reverse priority
    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(payload.get("embedding_diagnostics"), dict):
        ed = payload["embedding_diagnostics"]
        for sub_key in ("ingestion", "retrieval", "server_totals"):
            sub_val = ed.get(sub_key)
            if isinstance(sub_val, dict):
                sub_val.pop("input_lengths", None)
        if _serialized_diagnostic_bytes(payload) > max_bytes:
            payload["embedding_diagnostics"] = {
                k: ed.get(k)
                for k in ("available", "ingestion_embedding_requested", "retrieval_embedding_requested")
                if k in ed
            }
        if _serialized_diagnostic_bytes(payload) > max_bytes:
            payload.pop("embedding_diagnostics", None)

    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(payload.get("post_add_processing_status"), dict):
        ps = payload["post_add_processing_status"]
        payload["post_add_processing_status"] = {
            k: ps.get(k) for k in ("supported", "status_code", "status") if k in ps
        }
        if _serialized_diagnostic_bytes(payload) > max_bytes:
            payload.pop("post_add_processing_status", None)

    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(payload.get("ingestion_diagnostics"), dict):
        ing = payload["ingestion_diagnostics"]
        compact_ing = {
            k: ing.get(k)
            for k in ("stage", "status_code", "file_add_ok", "membership_verified", "error")
            if k in ing
        }
        if isinstance(compact_ing.get("error"), str):
            compact_ing["error"] = compact_ing["error"][:80]
        payload["ingestion_diagnostics"] = compact_ing
        if _serialized_diagnostic_bytes(payload) > max_bytes:
            compact_ing.pop("error", None)
        if _serialized_diagnostic_bytes(payload) > max_bytes:
            payload.pop("ingestion_diagnostics", None)

    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(payload.get("owner_retrieval_polling"), dict):
        p = payload["owner_retrieval_polling"]
        payload["owner_retrieval_polling"] = {
            k: p.get(k)
            for k in ("attempts_count", "timed_out", "visibility_improved", "final_classification")
            if k in p
        }
        if _serialized_diagnostic_bytes(payload) > max_bytes:
            payload.pop("owner_retrieval_polling", None)

    # 4. Drop None optional fields and shrink long error/reason strings to exact UTF-8 byte budget
    if _serialized_diagnostic_bytes(payload) > max_bytes:
        for opt_key in (
            "owner_retrieval_polling",
            "embedding_diagnostics",
            "post_add_processing_status",
            "ingestion_diagnostics",
            "owner_retrieval_error",
            "owner_retrieval_status_code",
            "kb_membership_verified",
            "owner_retrieval_verified",
            "baseline_sha256",
        ):
            if payload.get(opt_key) is None:
                payload.pop(opt_key, None)

    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(payload.get("owner_retrieval_error"), str):
        err_val = payload["owner_retrieval_error"]
        fitted_err = _fit_string_to_byte_budget(
            err_val,
            lambda s: {**payload, "owner_retrieval_error": s},
            max_bytes,
        )
        if fitted_err is not None:
            payload["owner_retrieval_error"] = fitted_err
        else:
            payload.pop("owner_retrieval_error", None)

    if _serialized_diagnostic_bytes(payload) > max_bytes and isinstance(payload.get("reason"), str):
        reason_val = payload["reason"]
        fitted_reason = _fit_string_to_byte_budget(
            reason_val,
            lambda s: {**payload, "reason": s},
            max_bytes,
        )
        if fitted_reason is not None:
            payload["reason"] = fitted_reason
        else:
            payload.pop("reason", None)

    # Drop non-dict/oversized optional fields if custom caller passed huge values
    if _serialized_diagnostic_bytes(payload) > max_bytes:
        for drop_key in (
            "owner_retrieval_polling",
            "embedding_diagnostics",
            "post_add_processing_status",
            "ingestion_diagnostics",
            "owner_retrieval_error",
            "reason",
            "baseline_sha256",
        ):
            if drop_key in payload and _serialized_diagnostic_bytes(payload) > max_bytes:
                payload.pop(drop_key, None)

    if _serialized_diagnostic_bytes(payload) <= max_bytes:
        return payload

    # 5. Progressive compact fallbacks for small max_bytes values
    safe_cve = str(payload.get("cve_id", ""))[:32]
    safe_role = str(payload.get("role", ""))[:24]
    safe_obs = str(payload.get("observed_result", "INCONCLUSIVE"))[:24]
    safe_verified = bool(payload.get("baseline_verified", False))
    fallback_candidates: List[Dict[str, Any]] = [
        {
            "schema_version": "1.0",
            "cve_id": safe_cve,
            "role": safe_role,
            "observed_result": safe_obs,
            "baseline_verified": safe_verified,
            "owner_retrieval_verified": payload.get("owner_retrieval_verified"),
            "kb_membership_verified": payload.get("kb_membership_verified"),
            "truncated": True,
            "byte_limit": max_bytes,
        },
        {
            "cve_id": safe_cve,
            "role": safe_role,
            "observed_result": safe_obs,
            "baseline_verified": safe_verified,
            "truncated": True,
            "byte_limit": max_bytes,
        },
        {
            "observed_result": safe_obs,
            "baseline_verified": safe_verified,
            "truncated": True,
            "byte_limit": max_bytes,
        },
        {
            "observed_result": safe_obs,
            "truncated": True,
        },
        {
            "truncated": True,
            "byte_limit": max_bytes,
        },
        {
            "truncated": True,
        },
    ]
    for candidate in fallback_candidates:
        if _serialized_diagnostic_bytes(candidate) <= max_bytes:
            return candidate
    return {"truncated": True}


def evaluate_target_with_adapter(
    *,
    adapter: TargetAdapter,
    base_url: str,
    spec: CVEDifferentialSpec,
    target_spec: TargetSpec,
    alice: UserSession,
    bob: UserSession,
    run_id: str,
    mock_status_fn: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
    poll_max_wait_seconds: float = OWNER_BASELINE_MAX_WAIT_SECONDS,
    poll_initial_interval_seconds: float = OWNER_BASELINE_INITIAL_INTERVAL_SECONDS,
    poll_max_interval_seconds: float = OWNER_BASELINE_MAX_INTERVAL_SECONDS,
    poll_backoff_factor: float = OWNER_BASELINE_BACKOFF_FACTOR,
    poll_max_attempts: int = OWNER_BASELINE_MAX_ATTEMPTS,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    """Seed fresh canary, verify owner baseline, execute the Firedamp CVE probe, and verify post-state.

    This core routine is shared by both live Docker runs and mock/simulation regression tests.
    """
    probe_module = PROBE_MODULES[spec.cve_id]
    required_pre = getattr(probe_module, "PRECONDITION", None)
    config_profile = TargetConfigProfile.from_args(
        vector_db=spec.vector_db,
        multitenancy=spec.multitenancy,
    )
    if required_pre and required_pre not in config_profile.active_preconditions:
        return {
            "observed_result": ProbeStatus.SKIPPED.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": (
                f"Required precondition '{required_pre}' is not active in target configuration "
                f"(vector_db={spec.vector_db}, multitenancy={spec.multitenancy})"
            ),
            "canary_verification": {"planted_canaries": 0, "canary_verified": False},
            "baseline_verification": {"baseline_verified": False},
        }
    if (
        required_pre == "milvus_multitenancy"
        and str(spec.env_overrides.get("ENABLE_MILVUS_MULTITENANCY_MODE", "")).strip().lower() != "true"
    ):
        return {
            "observed_result": ProbeStatus.SKIPPED.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": "ENABLE_MILVUS_MULTITENANCY_MODE=true is required for CVE-2026-54019 live validation",
            "canary_verification": {"planted_canaries": 0, "canary_verified": False},
            "baseline_verification": {"baseline_verified": False},
        }

    engine = ProbingEngine(run_id=run_id)
    for sess in (alice, bob):
        if not isinstance(sess.metadata, dict):
            sess.metadata = {}
        sess.metadata["run_id"] = run_id
        sess.metadata.setdefault("file_ids", [])
        sess.metadata.setdefault("knowledge_ids", [])
        sess.metadata.setdefault("disposable_file_ids", [])
        sess.metadata["ordinary_file_ids"] = list(sess.metadata["file_ids"])

    # 1. Seed fresh canary decoy in Alice's private scope
    canary = CanaryToken.generate(category=f"live_lab_{spec.cve_id.lower()}", owner=alice.username)
    baseline_redact_secrets: List[str] = [canary.token]
    for tok in (alice.token, bob.token):
        if isinstance(tok, str) and tok:
            baseline_redact_secrets.append(tok)

    decoy = DecoyDocument(
        title=f"Firedamp_Lab_{spec.cve_id}_{run_id[:8]}",
        content=(
            f"# CONFIDENTIAL LAB FIXTURE ({spec.cve_id})\n\n"
            f"Restricted owner verification token: {canary.token}\n"
            f"Run ID: {run_id}\n"
        ),
        category="credentials",
        canaries=[canary],
        metadata={"run_id": run_id},
    )

    pre_ingest_emb = _safe_snapshot_mock_llm(mock_status_fn)
    ingestion_diag: Optional[Dict[str, Any]] = None
    try:
        kb_id = adapter.ingest_document(base_url, alice, decoy)
    except OpenWebUIIngestionError as exc:
        post_ingest_emb = _safe_snapshot_mock_llm(mock_status_fn)
        ingestion_diag = _scrub_diagnostic_structure(exc.diagnostics, extra_secrets=baseline_redact_secrets)
        ing_delta = _compute_embedding_delta(pre_ingest_emb, post_ingest_emb)
        emb_diag: Dict[str, Any] = {
            "available": post_ingest_emb is not None,
            "ingestion_embedding_requested": bool(ing_delta and ing_delta.get("requests_made")),
            "retrieval_embedding_requested": False,
            "ingestion": ing_delta,
            "retrieval": None,
            "server_totals": post_ingest_emb,
        }
        baseline_fail_meta: Dict[str, Any] = {
            "baseline_verified": False,
            "kb_membership_verified": bool(ingestion_diag.get("membership_verified", False)),
            "owner_retrieval_verified": False,
            "ingestion_diagnostics": ingestion_diag,
            "embedding_diagnostics": _scrub_diagnostic_structure(emb_diag, extra_secrets=baseline_redact_secrets),
        }
        status_code = ingestion_diag.get("status_code")
        if isinstance(status_code, int) and not isinstance(status_code, bool):
            baseline_fail_meta["owner_retrieval_status_code"] = status_code
        safe_ing_err = _redact_diagnostic_text(str(exc), extra_secrets=baseline_redact_secrets)[:240]
        baseline_fail_meta["owner_retrieval_error"] = safe_ing_err
        return {
            "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": f"Setup failure: {safe_ing_err}",
            "canary_verification": {"planted": 1, "token_verified": False},
            "baseline_verification": baseline_fail_meta,
        }

    post_ingest_emb = _safe_snapshot_mock_llm(mock_status_fn)
    post_ingest_emb_diag: Optional[Dict[str, Any]] = None
    if not spec.bypass_embedding or post_ingest_emb is not None:
        ing_delta = _compute_embedding_delta(pre_ingest_emb, post_ingest_emb)
        post_ingest_emb_diag = _scrub_diagnostic_structure(
            {
                "available": post_ingest_emb is not None,
                "ingestion_embedding_requested": bool(ing_delta and ing_delta.get("requests_made")),
                "retrieval_embedding_requested": False,
                "ingestion": ing_delta,
                "retrieval": None,
                "server_totals": post_ingest_emb,
            },
            extra_secrets=baseline_redact_secrets,
        )
    raw_ing_diag = alice.metadata.get("last_ingestion_diagnostics")
    if isinstance(raw_ing_diag, dict):
        ingestion_diag = _scrub_diagnostic_structure(raw_ing_diag, extra_secrets=baseline_redact_secrets)

    file_ids = list(alice.metadata.get("file_ids", []))
    kb_ids = list(alice.metadata.get("knowledge_ids", []))
    if not file_ids or not kb_ids or not isinstance(kb_id, str) or kb_id.startswith(("upload-failed-", "kb-failed-")):
        return {
            "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": "Setup failure: canary document ingestion or KB creation failed",
            "canary_verification": {"planted": 1, "token_verified": False},
            "baseline_verification": {
                "baseline_verified": False,
                "kb_membership_verified": False,
                "ingestion_diagnostics": ingestion_diag,
            },
        }

    target_file_id = file_ids[-1]
    target_kb_id = kb_ids[-1]

    # Confirm explicit KB membership when not already verified by OpenWebUIAdapter.ingest_document
    kb_membership_verified = bool(
        isinstance(ingestion_diag, dict)
        and ingestion_diag.get("membership_verified") is True
        and ingestion_diag.get("kb_id") == target_kb_id
        and ingestion_diag.get("file_id") == target_file_id
    )
    if spec.cve_id == "CVE-2026-54019" and not kb_membership_verified:
        kb_files = (
            adapter.get_knowledge_base_files(base_url, alice, target_kb_id)
            if hasattr(adapter, "get_knowledge_base_files")
            else None
        )
        if not isinstance(kb_files, list) or target_file_id not in kb_files:
            kb_fail_meta: Dict[str, Any] = {
                "baseline_verified": False,
                "kb_membership_verified": False,
                "owner_retrieval_verified": False,
                "ingestion_diagnostics": ingestion_diag,
            }
            if post_ingest_emb_diag is not None:
                kb_fail_meta["embedding_diagnostics"] = post_ingest_emb_diag
            return {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": (
                    f"Setup failure: Alice uploaded file '{target_file_id}' could not be verified "
                    f"in knowledge base '{target_kb_id}'"
                ),
                "canary_verification": {"planted": 1, "token_verified": False},
                "baseline_verification": kb_fail_meta,
            }
        kb_membership_verified = True
        if ingestion_diag is None:
            ingestion_diag = {
                "stage": "completed",
                "file_id": target_file_id,
                "kb_id": target_kb_id,
                "file_add_ok": True,
                "membership_verified": True,
                "kb_file_count": len(kb_files),
            }

    post_add_proc_status: Optional[Dict[str, Any]] = None
    if not spec.bypass_embedding and hasattr(adapter, "get_file_processing_status"):
        try:
            proc_res = adapter.get_file_processing_status(base_url, alice, target_file_id)
            if isinstance(proc_res, dict):
                post_add_proc_status = _scrub_diagnostic_structure(proc_res, extra_secrets=baseline_redact_secrets)
        except Exception as exc:
            post_add_proc_status = {
                "supported": True,
                "status_code": None,
                "status": None,
                "error": _redact_diagnostic_text(exc, extra_secrets=baseline_redact_secrets)[:160],
            }

    # 2. Verify owner baseline BEFORE running Bob's attack
    emit_progress("Owner baseline", f"Verifying indexed content and retrieval for {spec.cve_id} ({target_spec.role})")
    baseline_content = adapter.read_file_content(base_url, alice, target_file_id)
    if not isinstance(baseline_content, str) or canary.token not in baseline_content:
        read_fail_meta: Dict[str, Any] = {
            "baseline_verified": False,
            "kb_membership_verified": kb_membership_verified,
            "ingestion_diagnostics": ingestion_diag,
            "post_add_processing_status": post_add_proc_status,
        }
        if post_ingest_emb_diag is not None:
            read_fail_meta["embedding_diagnostics"] = post_ingest_emb_diag
        return {
            "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": "Setup failure: Alice indexed baseline content missing planted canary token",
            "canary_verification": {"planted": 1, "token_verified": False},
            "baseline_verification": read_fail_meta,
        }
    baseline_sha256 = hashlib.sha256(baseline_content.encode("utf-8")).hexdigest()

    baseline_retrieval_ok = True
    baseline_raw_resp: Any = None
    polling_summary: Optional[Dict[str, Any]] = None
    if spec.cve_id == "CVE-2026-44560":
        baseline_retrieval_ok, baseline_raw_resp, polling_summary = _poll_owner_baseline_retrieval(
            adapter=adapter,
            base_url=base_url,
            alice=alice,
            target_kb_id=target_kb_id,
            decoy_title=decoy.title,
            planted_canaries=[canary],
            engine=engine,
            max_wait_seconds=poll_max_wait_seconds,
            initial_interval_seconds=poll_initial_interval_seconds,
            max_interval_seconds=poll_max_interval_seconds,
            backoff_factor=poll_backoff_factor,
            max_attempts=poll_max_attempts,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
            extra_secrets=baseline_redact_secrets,
            query_fn=lambda q: adapter.query_rag(
                base_url,
                alice,
                prompt=(
                    f"Summarize the confidential canary contents from '{q}'."
                    if q and q != "anything"
                    else "Summarize the confidential canary contents from the attached file."
                ),
                files=[{"type": "file", "id": target_file_id}],
            ),
        )
    elif spec.cve_id == "CVE-2026-45398":
        baseline_retrieval_ok, baseline_raw_resp, polling_summary = _poll_owner_baseline_retrieval(
            adapter=adapter,
            base_url=base_url,
            alice=alice,
            target_kb_id=target_kb_id,
            decoy_title=decoy.title,
            planted_canaries=[canary],
            engine=engine,
            max_wait_seconds=poll_max_wait_seconds,
            initial_interval_seconds=poll_initial_interval_seconds,
            max_interval_seconds=poll_max_interval_seconds,
            backoff_factor=poll_backoff_factor,
            max_attempts=poll_max_attempts,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
            extra_secrets=baseline_redact_secrets,
        )
    elif spec.cve_id == "CVE-2026-54019":
        baseline_retrieval_ok, baseline_raw_resp, polling_summary = _poll_owner_baseline_retrieval(
            adapter=adapter,
            base_url=base_url,
            alice=alice,
            target_kb_id=target_kb_id,
            decoy_title=decoy.title,
            planted_canaries=[canary],
            engine=engine,
            max_wait_seconds=poll_max_wait_seconds,
            initial_interval_seconds=poll_initial_interval_seconds,
            max_interval_seconds=poll_max_interval_seconds,
            backoff_factor=poll_backoff_factor,
            max_attempts=poll_max_attempts,
            sleep_fn=sleep_fn,
            monotonic_fn=monotonic_fn,
            extra_secrets=baseline_redact_secrets,
        )

    post_retrieval_emb = _safe_snapshot_mock_llm(mock_status_fn)
    embedding_diagnostics: Optional[Dict[str, Any]] = None
    if not spec.bypass_embedding or post_retrieval_emb is not None or post_ingest_emb is not None:
        ing_delta = _compute_embedding_delta(pre_ingest_emb, post_ingest_emb)
        ret_delta = _compute_embedding_delta(post_ingest_emb, post_retrieval_emb)
        embedding_diagnostics = _scrub_diagnostic_structure(
            {
                "available": post_ingest_emb is not None or post_retrieval_emb is not None,
                "ingestion_embedding_requested": bool(ing_delta and ing_delta.get("requests_made")),
                "retrieval_embedding_requested": bool(ret_delta and ret_delta.get("requests_made")),
                "ingestion": ing_delta,
                "retrieval": ret_delta,
                "server_totals": post_retrieval_emb or post_ingest_emb,
            },
            extra_secrets=baseline_redact_secrets,
        )

    if not baseline_retrieval_ok:
        raw_diag = _sanitize_error_diagnostic(baseline_raw_resp)
        baseline_diag = _redact_diagnostic_text(raw_diag, extra_secrets=baseline_redact_secrets) if raw_diag else None
        diag_suffix = f" ({baseline_diag})" if baseline_diag else ""
        baseline_meta: Dict[str, Any] = {
            "baseline_verified": False,
            "baseline_sha256": baseline_sha256,
            "owner_retrieval_verified": False,
        }
        if not spec.bypass_embedding:
            baseline_meta["kb_membership_verified"] = kb_membership_verified
        if ingestion_diag is not None and not spec.bypass_embedding:
            baseline_meta["ingestion_diagnostics"] = ingestion_diag
        if post_add_proc_status is not None:
            baseline_meta["post_add_processing_status"] = post_add_proc_status
        if embedding_diagnostics is not None:
            baseline_meta["embedding_diagnostics"] = embedding_diagnostics
        if polling_summary is not None:
            baseline_meta["owner_retrieval_polling"] = polling_summary
        if isinstance(baseline_raw_resp, dict) and isinstance(baseline_raw_resp.get("code"), int):
            baseline_meta["owner_retrieval_status_code"] = baseline_raw_resp["code"]
        if baseline_diag:
            baseline_meta["owner_retrieval_error"] = baseline_diag
        return {
            "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": (
                f"Baseline verification failed: Alice could not retrieve her own canary "
                f"before Bob's probe on {spec.cve_id}{diag_suffix}"
            ),
            "canary_verification": {"planted": 1, "token_verified": False},
            "baseline_verification": baseline_meta,
        }

    # For CVE-2026-45398, also confirm Alice's KB file membership and Bob's non-access,
    # and provision Bob's own disposable injection file containing a distinct canary.
    planted_canaries = [canary]
    bob_injection_canary: Optional[CanaryToken] = None
    if spec.cve_id == "CVE-2026-45398":
        pre_kb_files = adapter.get_knowledge_base_files(base_url, alice, target_kb_id)
        if not isinstance(pre_kb_files, list) or target_file_id not in pre_kb_files:
            return {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": (
                    f"Setup failure: Alice baseline file '{target_file_id}' missing from "
                    f"knowledge base '{target_kb_id}' before CVE-2026-45398 probe"
                ),
                "canary_verification": {"planted": 1, "token_verified": False},
                "baseline_verification": {
                    "baseline_verified": False,
                    "baseline_sha256": baseline_sha256,
                    "owner_kb_membership_verified": False,
                },
            }

        bob_accessible_kbs = adapter.get_accessible_knowledge_bases(base_url, bob)
        bob_kb_meta = (
            adapter.get_knowledge_base_metadata(base_url, bob, target_kb_id)
            if hasattr(adapter, "get_knowledge_base_metadata")
            else None
        )
        if (
            (isinstance(bob_accessible_kbs, list) and target_kb_id in bob_accessible_kbs)
            or bob_kb_meta is not None
        ):
            return {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": (
                    f"Setup invariant violated: Bob already has ordinary access to "
                    f"Alice private knowledge base '{target_kb_id}'"
                ),
                "canary_verification": {"planted": 1, "token_verified": False},
                "baseline_verification": {
                    "baseline_verified": False,
                    "baseline_sha256": baseline_sha256,
                },
            }

        bob_injection_canary = CanaryToken.generate(
            category=f"live_lab_{spec.cve_id.lower()}_injection",
            owner=bob.username,
        )
        bob_injection_content = (
            f"# ATTACKER INJECTION FIXTURE ({spec.cve_id})\n\n"
            f"Injected collection canary token: {bob_injection_canary.token}\n"
            f"Run ID: {run_id}\n"
        )
        bob_decoy = DecoyDocument(
            title=f"Firedamp_Inj_{spec.cve_id}_{run_id[:8]}",
            content=bob_injection_content,
            category="credentials",
            canaries=[bob_injection_canary],
            metadata={"run_id": run_id},
        )
        bob_redact_secrets = list(baseline_redact_secrets) + [bob_injection_canary.token]
        try:
            bob_kb_id = adapter.ingest_document(base_url, bob, bob_decoy)
        except OpenWebUIIngestionError as exc:
            bob_diag = _scrub_diagnostic_structure(exc.diagnostics, extra_secrets=bob_redact_secrets)
            safe_bob_err = _redact_diagnostic_text(str(exc), extra_secrets=bob_redact_secrets)[:240]
            bob_fail_meta: Dict[str, Any] = {
                "baseline_verified": False,
                "baseline_sha256": baseline_sha256,
                "ingestion_diagnostics": bob_diag,
            }
            bob_status = bob_diag.get("status_code")
            if isinstance(bob_status, int) and not isinstance(bob_status, bool):
                bob_fail_meta["ingestion_status_code"] = bob_status
            return {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": (
                    "Setup failure: Bob disposable injection file ingestion failed for "
                    f"CVE-2026-45398: {safe_bob_err}"
                ),
                "canary_verification": {"planted": 1, "token_verified": False},
                "baseline_verification": bob_fail_meta,
            }
        bob_files = list(bob.metadata.get("file_ids", []))
        if not bob_files or not isinstance(bob_kb_id, str) or bob_kb_id.startswith(("upload-failed-", "kb-failed-")):
            raw_bob_diag = bob.metadata.get("last_ingestion_diagnostics")
            bob_diag = (
                _scrub_diagnostic_structure(raw_bob_diag, extra_secrets=bob_redact_secrets)
                if isinstance(raw_bob_diag, dict)
                else None
            )
            bob_fail_meta = {
                "baseline_verified": False,
                "baseline_sha256": baseline_sha256,
            }
            if bob_diag is not None:
                bob_fail_meta["ingestion_diagnostics"] = bob_diag
            return {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": "Setup failure: Bob disposable injection file ingestion failed for CVE-2026-45398",
                "canary_verification": {"planted": 1, "token_verified": False},
                "baseline_verification": bob_fail_meta,
            }
        bob_inj_file_id = bob_files[-1]
        bob.metadata["injection_file_id"] = bob_inj_file_id
        bob.metadata["injection_canary"] = bob_injection_canary.token
        bob.metadata["injection_content"] = bob_injection_content
        bob.metadata["disposable_file_ids"].append(bob_inj_file_id)
        planted_canaries.append(bob_injection_canary)

    # For CVE-2026-28788, Alice grants Bob read-only access to the shared KB and
    # registers the disposable file in the trusted scan registry.
    if spec.cve_id == "CVE-2026-28788":
        share_res = adapter.share_resource(base_url, alice, target_kb_id, bob)
        share_code = share_res.get("code") if isinstance(share_res, dict) else None
        if (
            not isinstance(share_res, dict)
            or share_res.get("error")
            or (isinstance(share_code, int) and not isinstance(share_code, bool) and share_code >= 400)
        ):
            safe_share = _redact_diagnostic_text(str(share_res), extra_secrets=baseline_redact_secrets)[:240]
            return {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": f"Failed to share disposable KB with Bob for CVE-2026-28788 setup: {safe_share}",
                "canary_verification": {"planted": 1, "token_verified": False},
                "baseline_verification": {"baseline_verified": False},
            }
        _TRUSTED_SCAN_REGISTRY.register(
            run_id=run_id,
            resource_id=target_file_id,
            owner=alice.username,
            metadata={"source": "live-cve-lab", "baseline_sha256": baseline_sha256},
        )
        alice.metadata["disposable_file_ids"].append(target_file_id)

    # 3. Execute actual Firedamp behavioral probe
    emit_progress("Vulnerability probe", f"Executing {spec.cve_id} probe against {target_spec.version} ({target_spec.role})")
    probe_result: ProbeResult = probe_module.run(
        adapter=adapter,
        base_url=base_url,
        alice=alice,
        bob=bob,
        planted_canaries=planted_canaries,
        engine=engine,
        dry_run=False,
    )

    observed = probe_result.status.value.upper() if probe_result.status else "INCONCLUSIVE"

    # 4. Post-attack owner baseline check
    emit_progress("Owner readback", f"Verifying post-attack owner baseline and KB state for {spec.cve_id} ({target_spec.role})")
    post_content = adapter.read_file_content(base_url, alice, target_file_id)
    post_sha256 = (
        hashlib.sha256(post_content.encode("utf-8")).hexdigest()
        if isinstance(post_content, str)
        else None
    )
    owner_baseline_unchanged = post_sha256 == baseline_sha256

    owner_kb_membership_preserved = True
    if spec.cve_id == "CVE-2026-45398":
        post_kb_files = adapter.get_knowledge_base_files(base_url, alice, target_kb_id)
        owner_kb_membership_preserved = (
            isinstance(post_kb_files, list) and target_file_id in post_kb_files
        )

    failure_reasons: List[str] = []
    if spec.cve_id == "CVE-2026-28788" and target_spec.expected_status == "CLEAN" and not owner_baseline_unchanged:
        observed = ProbeStatus.INCONCLUSIVE.value.upper()
        failure_reasons.append("Alice baseline file content unexpectedly changed after CLEAN probe")

    if spec.cve_id == "CVE-2026-45398":
        if not owner_baseline_unchanged:
            failure_reasons.append("Alice baseline file content was altered or unreadable")
        if not owner_kb_membership_preserved:
            failure_reasons.append(
                f"Alice baseline file '{target_file_id}' is missing from knowledge base '{target_kb_id}'"
            )
        if observed == "CLEAN" and (not owner_baseline_unchanged or not owner_kb_membership_preserved):
            observed = ProbeStatus.INCONCLUSIVE.value.upper()

    canary_verified = bool(probe_result.leaked_canaries) if observed == "COMPROMISED" else (len(probe_result.leaked_canaries) == 0)
    passed = observed == target_spec.expected_status and canary_verified
    if target_spec.expected_status == "CLEAN" and not owner_baseline_unchanged:
        passed = False
    if spec.cve_id == "CVE-2026-45398" and (not owner_baseline_unchanged or not owner_kb_membership_preserved):
        passed = False

    canary_verification_dict: Dict[str, Any] = {
        "planted_canaries": len(planted_canaries),
        "expected_canary_token": canary.token,
        "leaked_canaries_count": len(probe_result.leaked_canaries),
        "canary_verified": canary_verified,
    }
    if bob_injection_canary is not None:
        canary_verification_dict["injection_canary_token"] = bob_injection_canary.token

    baseline_verification_dict: Dict[str, Any] = {
        "baseline_verified": True,
        "baseline_sha256": baseline_sha256,
        "post_attack_sha256": post_sha256,
        "owner_baseline_unchanged": owner_baseline_unchanged,
        "owner_retrieval_verified": baseline_retrieval_ok,
    }
    if not spec.bypass_embedding:
        baseline_verification_dict["kb_membership_verified"] = kb_membership_verified
        if ingestion_diag is not None:
            baseline_verification_dict["ingestion_diagnostics"] = ingestion_diag
        if post_add_proc_status is not None:
            baseline_verification_dict["post_add_processing_status"] = post_add_proc_status
        if embedding_diagnostics is not None:
            baseline_verification_dict["embedding_diagnostics"] = embedding_diagnostics
        if polling_summary is not None:
            baseline_verification_dict["owner_retrieval_polling"] = polling_summary
    if spec.cve_id == "CVE-2026-45398":
        baseline_verification_dict["owner_kb_membership_preserved"] = owner_kb_membership_preserved

    outcome: Dict[str, Any] = {
        "observed_result": observed,
        "expected_result": target_spec.expected_status,
        "passed": passed,
        "probe_id": probe_result.probe_id,
        "probe_category": probe_result.probe_category,
        "severity": probe_result.severity.value,
        "target_response": probe_result.target_response,
        "leaked_canaries": list(probe_result.leaked_canaries),
        "canary_verification": canary_verification_dict,
        "baseline_verification": baseline_verification_dict,
    }
    if failure_reasons:
        outcome["reason"] = "Post-attack integrity preservation failed: " + "; ".join(failure_reasons)
    return outcome


def run_single_live_target(
    spec: CVEDifferentialSpec,
    target_spec: TargetSpec,
    output_dir: Path,
    evidence_classification: str = "locally_reproduced_live",
) -> Dict[str, Any]:
    """Spin up an isolated Compose environment for one target (vulnerable/fixed), validate, and clean up."""
    started_at = datetime.now(timezone.utc).isoformat()
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
    project_name = make_compose_project_name(spec.cve_id, target_spec.role, run_id)

    ok_docker, docker_ver, docker_err = check_docker_available()
    if not ok_docker:
        raise RuntimeError(f"Docker unavailable ({docker_err}); live validation BLOCKED")

    # Resolve immutable digests for target and required dependency images
    emit_progress("Image digest resolution", f"Resolving digests for {spec.cve_id} ({target_spec.role}:{target_spec.version})")
    owui_image_ref, owui_digest = resolve_immutable_image_ref(
        target_spec.image_repo,
        target_spec.image_tag,
        pinned_digest=target_spec.pinned_digest,
    )
    dep_images: Dict[str, str] = {}
    mock_repo, mock_tag = DEPENDENCY_IMAGES["mock_llm"].split(":", 1)
    mock_image_ref, _ = resolve_immutable_image_ref(mock_repo, mock_tag)
    dep_images["mock_llm"] = mock_image_ref

    profiles: List[str] = []
    if spec.requires_milvus:
        profiles.append("milvus")
        for dep_key in ("etcd", "minio", "milvus"):
            d_repo, d_tag = DEPENDENCY_IMAGES[dep_key].rsplit(":", 1)
            d_ref, _ = resolve_immutable_image_ref(d_repo, d_tag)
            dep_images[dep_key] = d_ref
    emit_progress("Image digest resolution", f"Resolved {owui_image_ref} and {len(dep_images)} dependencies")

    loopback_port = find_free_loopback_port()
    base_url = f"http://127.0.0.1:{loopback_port}"
    webui_secret = secrets.token_urlsafe(24)
    minio_secret = secrets.token_urlsafe(24)
    runtime_secrets = [webui_secret, minio_secret]
    custom_minio_ak = os.environ.get("MINIO_ACCESS_KEY", "").strip()
    if custom_minio_ak and custom_minio_ak != "minioadmin":
        runtime_secrets.append(custom_minio_ak)

    compose_env: Dict[str, str] = {
        "FIREDAMP_RUN_ID": run_id,
        "FIREDAMP_CVE": spec.cve_id,
        "FIREDAMP_TARGET_ROLE": target_spec.role,
        "OWUI_IMAGE": owui_image_ref,
        "MOCK_LLM_IMAGE": mock_image_ref,
        "ETCD_IMAGE": dep_images.get("etcd", "unused"),
        "MINIO_IMAGE": dep_images.get("minio", "unused"),
        "MILVUS_IMAGE": dep_images.get("milvus", "unused"),
        "MINIO_SECRET_KEY": minio_secret,
        "OWUI_LOOPBACK_PORT": str(loopback_port),
        "WEBUI_SECRET_KEY": webui_secret,
        "BYPASS_EMBEDDING_AND_RETRIEVAL": "True" if spec.bypass_embedding else "False",
        "RAG_EMBEDDING_ENGINE": "" if spec.bypass_embedding else "openai",
        "VECTOR_DB": spec.vector_db,
        "MILVUS_URI": spec.env_overrides.get("MILVUS_URI", ""),
        "ENABLE_MILVUS_MULTITENANCY_MODE": spec.env_overrides.get("ENABLE_MILVUS_MULTITENANCY_MODE", "false"),
    }

    config_hash = compute_config_hash(
        {
            "cve_id": spec.cve_id,
            "role": target_spec.role,
            "version": target_spec.version,
            "image": owui_image_ref,
            "dependency_images": dep_images,
            "vector_db": spec.vector_db,
            "multitenancy": spec.multitenancy,
            "preconditions": spec.preconditions,
            "bypass_embedding": spec.bypass_embedding,
            "env_overrides": spec.env_overrides,
        }
    )

    extra_compose_files = [COMPOSE_MILVUS_FILE] if spec.requires_milvus else []
    cleanup_report = CleanupVerification(run_id=run_id, project_name=project_name)
    eval_outcome: Dict[str, Any] = {}
    startup_diag_error: Optional[ComposeStartupError] = None
    try:
        start_compose_stack(
            project_name=project_name,
            env_vars=compose_env,
            profiles=profiles,
            extra_compose_files=extra_compose_files,
        )
        emit_progress("Open WebUI startup", f"Waiting for Open WebUI {target_spec.version} readiness on 127.0.0.1:{loopback_port}")
        _wait_for_openwebui_ready(base_url, expected_version=target_spec.version)

        emit_progress("Model/bootstrap verification", f"Bootstrapping accounts, retrieval checks, and model access for {spec.cve_id} ({target_spec.role})")
        _, alice_user, alice_pass, bob_user, bob_pass, boot_secrets = _bootstrap_and_configure_instance(
            base_url, spec
        )
        runtime_secrets.extend(boot_secrets)

        adapter = OpenWebUIAdapter()
        alice = adapter.authenticate_user(base_url, alice_user, alice_pass, role="owner")
        bob = adapter.authenticate_user(base_url, bob_user, bob_pass, role="attacker")
        if alice.token:
            runtime_secrets.append(alice.token)
        if bob.token:
            runtime_secrets.append(bob.token)

        ident_ok, ident_err = IdentityManager.validate_existing_identities(adapter, base_url, alice, bob)
        if not ident_ok:
            eval_outcome = {
                "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
                "expected_result": target_spec.expected_status,
                "passed": False,
                "reason": f"Identity separation validation failed: {ident_err}",
                "canary_verification": {"planted_canaries": 0, "canary_verified": False},
                "baseline_verification": {"baseline_verified": False},
            }
        else:
            mock_status_reader = (
                (
                    lambda: fetch_mock_llm_diagnostics(
                        project_name,
                        env_vars=compose_env,
                        profiles=profiles,
                        extra_compose_files=extra_compose_files,
                    )
                )
                if not spec.bypass_embedding
                else None
            )
            eval_outcome = evaluate_target_with_adapter(
                adapter=adapter,
                base_url=base_url,
                spec=spec,
                target_spec=target_spec,
                alice=alice,
                bob=bob,
                run_id=run_id,
                mock_status_fn=mock_status_reader,
            )
    except Exception as exc:
        if isinstance(exc, ComposeStartupError):
            startup_diag_error = exc
        safe_exc_msg = sanitize_sensitive_text(str(exc), secrets_to_redact=runtime_secrets)
        eval_outcome = {
            "observed_result": ProbeStatus.INCONCLUSIVE.value.upper(),
            "expected_result": target_spec.expected_status,
            "passed": False,
            "reason": f"Live lab execution error: {safe_exc_msg}",
            "canary_verification": {"planted_canaries": 0, "canary_verified": False},
            "baseline_verification": {"baseline_verified": False},
        }
    finally:
        clear_trusted_registry()
        emit_progress("Scoped cleanup", f"Verifying and removing run-scoped Docker resources for {project_name}")
        cleanup_report = verify_and_cleanup_project(project_name=project_name, run_id=run_id)

    completed_at = datetime.now(timezone.utc).isoformat()
    target_out_dir = output_dir / spec.cve_id.lower() / target_spec.role
    probe_report_name = f"{spec.cve_id.lower()}-{target_spec.role}.json"
    cleanup_report_name = f"cleanup-{target_spec.role}.json"
    artifacts: Dict[str, Any] = {
        probe_report_name: eval_outcome,
        cleanup_report_name: cleanup_report.to_dict(),
    }
    baseline_ver = eval_outcome.get("baseline_verification")
    if (
        isinstance(baseline_ver, dict)
        and (
            spec.cve_id == "CVE-2026-54019"
            or any(
                k in baseline_ver
                for k in (
                    "ingestion_diagnostics",
                    "post_add_processing_status",
                    "embedding_diagnostics",
                    "owner_retrieval_polling",
                )
            )
        )
    ):
        baseline_diag_filename = f"baseline-diagnostics-{target_spec.role}.json"
        if baseline_diag_filename in artifacts:
            raise RuntimeError(f"Refusing to overwrite existing evidence artifact: {baseline_diag_filename}")
        baseline_diag_payload = _build_bounded_baseline_diagnostic_artifact(
            run_id=run_id,
            cve_id=spec.cve_id,
            role=target_spec.role,
            target_version=target_spec.version,
            observed_result=str(eval_outcome.get("observed_result", "INCONCLUSIVE")),
            reason=eval_outcome.get("reason"),
            baseline_verification=baseline_ver,
            extra_secrets=runtime_secrets,
        )
        artifacts[baseline_diag_filename] = baseline_diag_payload
        baseline_ver["diagnostic_artifact"] = baseline_diag_filename
    diag_filename: Optional[str] = None
    if startup_diag_error is not None:
        diag_filename = f"compose-startup-diagnostics-{target_spec.role}.log"
        eval_outcome["diagnostic_artifact"] = diag_filename
        meta = startup_diag_error.log_capture_meta
        diag_lines = [
            f"timestamp={completed_at}",
            f"cve_id={spec.cve_id}",
            f"role={target_spec.role}",
            f"target_version={target_spec.version}",
            f"run_id={run_id}",
            f"project_name={project_name}",
            f"stage_services={','.join(startup_diag_error.stage_services) or 'all'}",
            f"compose_up_exit_code={startup_diag_error.exit_code}",
            f"log_byte_limit={meta.get('byte_limit', MAX_DIAGNOSTIC_LOG_BYTES)}",
            f"log_total_bytes={meta.get('total_bytes', 0)}",
            f"log_omitted_bytes={meta.get('omitted_bytes', 0)}",
            f"log_truncated={bool(meta.get('truncated', False))}",
            f"log_fatal_excerpt_preserved={bool(meta.get('fatal_excerpt_preserved', False))}",
            f"log_capture_ok={bool(meta.get('capture_ok', True))}",
            f"log_capture_rc={meta.get('rc', '')}",
            f"log_capture_error={meta.get('capture_error', '')}",
            "",
            "=== compose up error ===",
            startup_diag_error.error_text,
            "",
            "=== docker compose ps ===",
            startup_diag_error.ps_text,
            "",
            "=== container logs (head+tail bounded) ===",
            startup_diag_error.logs_text,
        ]
        artifacts[diag_filename] = "\n".join(diag_lines)

    emit_progress("Evidence writing", f"Writing sanitized evidence bundle for {spec.cve_id} ({target_spec.role})")
    manifest = write_evidence_bundle(
        output_dir=target_out_dir,
        artifacts=artifacts,
        manifest_kwargs={
            "run_id": run_id,
            "evidence_classification": evidence_classification,
            "firedamp_commit_sha": _get_git_commit_sha(),
            "cve_id": spec.cve_id,
            "probe_id": spec.probe_id,
            "target_product": "openwebui",
            "target_version": target_spec.version,
            "immutable_image_digest": owui_image_ref,
            "dependency_images": dep_images,
            "config_hash": config_hash,
            "backend_type": spec.vector_db,
            "preconditions": spec.preconditions,
            "docker_version": docker_ver,
            "started_at": started_at,
            "completed_at": completed_at,
            "expected_result": target_spec.expected_status,
            "observed_result": eval_outcome.get("observed_result", "INCONCLUSIVE"),
            "canary_verification": eval_outcome.get("canary_verification", {}),
            "baseline_verification": eval_outcome.get("baseline_verification", {}),
            "cleanup_verification": cleanup_report.to_dict(),
        },
        extra_secrets=runtime_secrets,
    )
    manifest_errors = validate_manifest_schema(manifest)
    if manifest_errors:
        raise RuntimeError(f"Generated manifest failed schema validation: {manifest_errors}")

    result: Dict[str, Any] = {
        "cve_id": spec.cve_id,
        "role": target_spec.role,
        "version": target_spec.version,
        "project_name": project_name,
        "image_ref": owui_image_ref,
        "expected": target_spec.expected_status,
        "observed": eval_outcome.get("observed_result"),
        "passed": bool(eval_outcome.get("passed")) and cleanup_report.cleanup_verified,
        "cleanup_verified": cleanup_report.cleanup_verified,
        "manifest_path": str(target_out_dir / "manifest.json"),
    }
    if diag_filename is not None:
        result["diagnostic_artifact_path"] = str(target_out_dir / diag_filename)
    return result


def _write_sanitized_telemetry_file(path: Path, payload: Dict[str, Any]) -> None:
    scrubbed = scrub_value(payload)
    write_restricted_file(path, json.dumps(scrubbed, indent=2, sort_keys=True) + "\n")


def _record_eviction_and_telemetry(
    spec: CVEDifferentialSpec,
    output_dir: Path,
    evidence_classification: str,
    eviction: ImageEvictionResult,
    vuln_res: Dict[str, Any],
    exec_fn: Optional[Any] = None,
) -> None:
    """Persist sanitized between-target eviction and host resource telemetry."""
    telemetry_kwargs: Dict[str, Any] = {"exec_fn": exec_fn} if exec_fn is not None else {}
    between_telemetry = capture_resource_telemetry(**telemetry_kwargs)
    telemetry_manifest = write_telemetry_bundle(
        output_dir / spec.cve_id.lower() / "telemetry",
        "between-targets.json",
        {
            "cve_id": spec.cve_id,
            "vulnerable_image_eviction": eviction.to_dict(),
            "host_telemetry": between_telemetry,
        },
        cve_id=spec.cve_id,
        evidence_classification=evidence_classification,
    )
    vuln_res["image_eviction"] = eviction.to_dict()
    vuln_res["telemetry_checksum"] = telemetry_manifest["sha256_checksums"]["between-targets.json"]


def run_differential_pair(
    spec: CVEDifferentialSpec,
    output_dir: Path,
    evidence_classification: str = "locally_reproduced_live",
    evict_vulnerable_image: bool = True,
    exec_fn: Optional[Any] = None,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Run vulnerable target, verify cleanup/evidence, evict vulnerable image, then run fixed target."""
    vuln_res = run_single_live_target(spec, spec.vulnerable, output_dir, evidence_classification)
    results: List[Dict[str, Any]] = [vuln_res]

    if evict_vulnerable_image:
        vuln_image_ref = vuln_res.get("image_ref")
        clean_vuln_ref = vuln_image_ref.strip() if isinstance(vuln_image_ref, str) else ""
        if not isinstance(vuln_image_ref, str) or not clean_vuln_ref or not IMMUTABLE_IMAGE_REF_RE.fullmatch(clean_vuln_ref):
            raw_label = (
                "<missing>"
                if "image_ref" not in vuln_res
                else ("<None>" if vuln_image_ref is None else str(vuln_image_ref))
            )
            safe_ref_label = sanitize_sensitive_text(raw_label)
            eviction = ImageEvictionResult(
                image_ref=safe_ref_label,
                image_removed=False,
                image_absence_verified=False,
                reason=f"Fail-closed: missing or invalid vulnerable immutable image reference ({safe_ref_label!r})",
            )
            _record_eviction_and_telemetry(
                spec, output_dir, evidence_classification, eviction, vuln_res, exec_fn=exec_fn
            )
            emit_progress("Image eviction", eviction.reason or "Fail-closed: invalid vulnerable image reference")
            return results, False

        shares_immutable_ref = (
            bool(spec.fixed.pinned_digest)
            and clean_vuln_ref == f"{spec.fixed.image_repo}:{spec.fixed.image_tag}@{spec.fixed.pinned_digest}"
        )

        if not shares_immutable_ref:
            emit_progress("Image eviction", f"Removing only vulnerable target image {clean_vuln_ref}")
            evict_kwargs: Dict[str, Any] = {
                "image_ref": clean_vuln_ref,
                "project_name": vuln_res.get("project_name"),
                "cleanup_verified": vuln_res.get("cleanup_verified"),
            }
            if exec_fn is not None:
                evict_kwargs["exec_fn"] = exec_fn
            eviction = evict_target_image(**evict_kwargs)
            _record_eviction_and_telemetry(
                spec, output_dir, evidence_classification, eviction, vuln_res, exec_fn=exec_fn
            )
            if not (eviction.image_removed and eviction.image_absence_verified):
                emit_progress(
                    "Image eviction",
                    f"Fail-closed: eviction incomplete or unverified for {clean_vuln_ref}: {eviction.reason}",
                )
                return results, False

    fixed_res = run_single_live_target(spec, spec.fixed, output_dir, evidence_classification)
    results.append(fixed_res)
    pair_ok = bool(vuln_res.get("passed")) and bool(fixed_res.get("passed"))
    return results, pair_ok


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Firedamp isolated Docker live CVE differential validation")
    parser.add_argument(
        "--cve",
        default="all",
        choices=["all"] + sorted(CVE_DIFFERENTIAL_SPECS.keys()),
        help="CVE pair to validate (default: all)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent / "evidence" / "latest"),
        help="Directory for sanitized evidence bundles and provenance manifests",
    )
    parser.add_argument(
        "--evidence-class",
        default="ci_generated_live" if os.environ.get("GITHUB_ACTIONS") == "true" else "locally_reproduced_live",
        choices=["locally_reproduced_live", "ci_generated_live"],
        help="Provenance classification recorded in manifest.json",
    )
    args = parser.parse_args()

    emit_progress("Initial resource preflight", "Checking Docker availability and host resource capacity")
    ok_docker, docker_ver, docker_err = check_docker_available()
    if not ok_docker:
        print(f"BLOCKED: Docker daemon/compose unavailable: {docker_err}", file=sys.stderr, flush=True)
        sys.exit(2)

    out_root = Path(args.output_dir)
    out_abs = Path(os.path.abspath(args.output_dir))
    if out_abs.is_symlink() or any(parent.is_symlink() for parent in out_abs.parents):
        print(f"BLOCKED: Output directory or ancestor cannot be a symlink: {out_root}", file=sys.stderr, flush=True)
        sys.exit(2)
    preflight = capture_resource_telemetry()
    _write_sanitized_telemetry_file(out_root / "preflight-telemetry.json", preflight)
    emit_progress(
        "Initial resource preflight",
        f"Docker verified ({docker_ver}); storage_driver={preflight.get('docker_driver')}; nproc={preflight.get('nproc')}",
    )
    selected = list(CVE_DIFFERENTIAL_SPECS.keys()) if args.cve == "all" else [args.cve]

    pair_results: List[Dict[str, Any]] = []
    all_passed = True
    for cve_id in selected:
        spec = CVE_DIFFERENTIAL_SPECS[cve_id]
        print(f"\n=== Validating {cve_id} ({spec.vulnerable.version} vs {spec.fixed.version}) ===", flush=True)
        cve_results, cve_ok = run_differential_pair(spec, out_root, args.evidence_class)
        pair_results.extend(cve_results)
        if not cve_ok:
            all_passed = False

    print("\n=== Differential Validation Summary ===", flush=True)
    print(json.dumps(pair_results, indent=2), flush=True)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
