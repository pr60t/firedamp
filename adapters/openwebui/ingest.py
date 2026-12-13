"""
Open WebUI Ingestion Mixin.
Handles multipart file uploads, knowledge collection creation, and file-to-knowledge linkage.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.request
import urllib.error
from typing import Dict, Any, Optional

from adapters.base import UserSession
try:
    from firedamp.core.engine import DecoyDocument, sanitize_sensitive_text
except ImportError:
    from core.engine import DecoyDocument, sanitize_sensitive_text

logger = logging.getLogger("firedamp.adapters.openwebui.ingest")

_CANARY_TOKEN_PATTERN = re.compile(r"CANARY-FRDP-[A-Za-z0-9\-]+")


def _redact_diagnostic_text(text: Any, extra_secrets: Optional[list[str]] = None) -> str:
    safe = sanitize_sensitive_text(text, secrets_to_redact=extra_secrets)
    return _CANARY_TOKEN_PATTERN.sub("[REDACTED_CANARY]", safe)


class OpenWebUIIngestionError(RuntimeError):
    """Controlled fail-closed ingestion error carrying sanitized diagnostics."""

    def __init__(self, message: str, *, diagnostics: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.diagnostics: Dict[str, Any] = dict(diagnostics or {})


def _extract_document_canary_tokens(document: Any) -> list[str]:
    tokens: list[str] = []
    canaries = getattr(document, "canaries", None)
    if isinstance(canaries, (list, tuple)):
        for c in canaries:
            tok = getattr(c, "token", None)
            if isinstance(tok, str) and tok:
                tokens.append(tok)
    return tokens


def _extract_session_secrets(session: Any, headers: Optional[Dict[str, str]] = None) -> list[str]:
    secrets: list[str] = []
    tok = getattr(session, "token", None) if session is not None else None
    if isinstance(tok, str) and len(tok) >= 8:
        secrets.append(tok)
    hdrs = headers if isinstance(headers, dict) else (getattr(session, "headers", None) if session is not None else None)
    if isinstance(hdrs, dict):
        auth = hdrs.get("Authorization") or hdrs.get("authorization")
        if isinstance(auth, str) and auth.lower().startswith("bearer "):
            bearer_val = auth[7:].strip()
            if len(bearer_val) >= 8 and bearer_val not in secrets:
                secrets.append(bearer_val)
    return secrets


def _sanitize_response_error(
    resp: Any,
    *,
    recorded_status: Optional[int] = None,
    secrets_to_redact: Optional[list[str]] = None,
) -> tuple[Optional[int], Optional[str]]:
    """Extract sanitized HTTP status code and concise error classification without raw bodies or canaries."""
    if not isinstance(resp, dict):
        return recorded_status, f"Malformed non-dict response ({type(resp).__name__})"

    raw_code = resp.get("code")
    status_code = (
        raw_code
        if isinstance(raw_code, int) and not isinstance(raw_code, bool)
        else recorded_status
    )

    err_val = resp.get("error")
    detail_val = resp.get("detail") if "id" not in resp else None
    err_source = err_val if err_val is not None else detail_val
    if err_source is not None:
        if isinstance(err_source, dict):
            msg = err_source.get("detail") or err_source.get("message") or json.dumps(err_source, ensure_ascii=True)
        else:
            msg = str(err_source)
        safe_msg = _redact_diagnostic_text(msg, extra_secrets=secrets_to_redact)[:200]
        return status_code, safe_msg

    if status_code is not None and not (200 <= status_code < 300):
        return status_code, f"Non-2xx HTTP status {status_code}"

    return status_code, None


class OpenWebUIIngestMixin:
    """Document upload, indexing, and collection management for Open WebUI."""

    def _multipart_upload(
        self,
        url: str,
        filename: str,
        content: bytes,
        content_type: str = "text/markdown",
        headers: Optional[Dict[str, str]] = None,
        timeout: int = 30,
    ) -> Dict[str, Any]:
        """Multipart/form-data file upload via stdlib."""
        boundary = "----FiredampBoundary9f3e"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")

        req_headers = {
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Accept": "application/json",
        }
        if headers:
            req_headers.update(headers)

        from . import _NO_REDIRECT_OPENER

        header_secrets = _extract_session_secrets(None, headers=headers)
        req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            safe_err = _redact_diagnostic_text(err_body, extra_secrets=header_secrets)[:200]
            logger.debug(f"Upload HTTP {e.code}")
            return {"error": safe_err, "code": e.code}
        except Exception as e:
            safe_err = _redact_diagnostic_text(e, extra_secrets=header_secrets)[:200]
            logger.warning(f"Upload failed: {safe_err}")
            return {"error": safe_err}

    def ingest_document(
        self,
        base_url: str,
        session: UserSession,
        document: DecoyDocument,
    ) -> str:
        """
        Strict knowledge-base ingestion pipeline:
        1. Upload document as file via multipart POST /api/v1/files/.
        2. Create a private knowledge collection (access_grants=[]).
        3. Wait for pre-association file processing readiness.
        4. Associate the file via POST /api/v1/knowledge/{kb_id}/file/add and fail closed on non-2xx/errors.
        5. Verify exact file membership via GET /api/v1/knowledge/{kb_id}/files.
        Returns the verified knowledge collection ID or raises OpenWebUIIngestionError.
        """
        base = base_url.rstrip("/")
        if not isinstance(session.metadata, dict):
            session.metadata = {}
        session.metadata.setdefault("file_ids", [])
        session.metadata.setdefault("knowledge_ids", [])
        redact_secrets = _extract_document_canary_tokens(document) + _extract_session_secrets(session)

        def _record_and_raise(message: str, diagnostics: Dict[str, Any]) -> None:
            safe_msg = _redact_diagnostic_text(message, extra_secrets=redact_secrets)
            safe_diag = {
                k: (
                    _redact_diagnostic_text(v, extra_secrets=redact_secrets)[:240]
                    if isinstance(v, str)
                    else v
                )
                for k, v in diagnostics.items()
            }
            session.metadata["last_ingestion_diagnostics"] = safe_diag
            logger.warning(safe_msg)
            raise OpenWebUIIngestionError(safe_msg, diagnostics=safe_diag)

        # 1. Upload file
        filename = document.title.replace(" ", "_") + ".md"
        file_content = document.content.encode("utf-8")

        upload_res = self._multipart_upload(
            f"{base}/api/v1/files/",
            filename=filename,
            content=file_content,
            headers=session.headers,
        )
        up_status, up_err = _sanitize_response_error(upload_res, secrets_to_redact=redact_secrets)
        file_id = upload_res.get("id") if isinstance(upload_res, dict) else None
        if up_err or not isinstance(file_id, str) or not file_id.strip():
            _record_and_raise(
                f"File upload failed (status={up_status}, error={up_err or 'missing file id'})",
                {
                    "stage": "file_upload",
                    "status_code": up_status,
                    "error": up_err or "missing file id",
                    "file_id": None,
                    "kb_id": None,
                    "membership_verified": False,
                },
            )
        file_id = file_id.strip()
        session.metadata["file_ids"].append(file_id)
        logger.info(f"Uploaded file '{filename}' -> {file_id}")

        # 2. Create private knowledge collection using Open WebUI v0.8+/v0.9+ access_grants schema
        if hasattr(self, "_set_last_http_status"):
            self._set_last_http_status(None)
        kb_res = self._json_request(
            f"{base}/api/v1/knowledge/create",
            method="POST",
            data={
                "name": f"firedamp-canary-{document.category}-{file_id[:8]}",
                "description": f"Firedamp canary collection ({document.category})",
                "data": {},
                "access_grants": [],
            },
            headers=session.headers,
        )
        kb_rec_status = self._get_last_http_status() if hasattr(self, "_get_last_http_status") else None
        kb_status, kb_err = _sanitize_response_error(
            kb_res,
            recorded_status=kb_rec_status,
            secrets_to_redact=redact_secrets,
        )
        kb_id = kb_res.get("id") if isinstance(kb_res, dict) else None
        if kb_err or not isinstance(kb_id, str) or not kb_id.strip():
            _record_and_raise(
                f"Knowledge collection creation failed (status={kb_status}, error={kb_err or 'missing knowledge id'})",
                {
                    "stage": "knowledge_create",
                    "file_id": file_id,
                    "kb_id": None,
                    "status_code": kb_status,
                    "error": kb_err or "missing knowledge id",
                    "membership_verified": False,
                },
            )
        kb_id = kb_id.strip()
        session.metadata["knowledge_ids"].append(kb_id)
        logger.info(f"Created knowledge collection -> {kb_id}")

        # 3. Preserve existing file processing readiness check before knowledge-base association
        pre_add_ready = bool(self._wait_for_file_ready(base, session, file_id))
        if not pre_add_ready:
            _record_and_raise(
                f"File {file_id} failed pre-association processing readiness check",
                {
                    "stage": "file_processing",
                    "file_id": file_id,
                    "kb_id": kb_id,
                    "pre_add_ready": False,
                    "status_code": None,
                    "error": "Pre-association file processing did not complete",
                    "membership_verified": False,
                },
            )

        # 4. Associate file with knowledge collection and validate actual HTTP result
        if hasattr(self, "_set_last_http_status"):
            self._set_last_http_status(None)
        link_res = self._json_request(
            f"{base}/api/v1/knowledge/{kb_id}/file/add",
            method="POST",
            data={"file_id": file_id},
            headers=session.headers,
        )
        link_rec_status = self._get_last_http_status() if hasattr(self, "_get_last_http_status") else None
        link_status, link_err = _sanitize_response_error(
            link_res,
            recorded_status=link_rec_status,
            secrets_to_redact=redact_secrets,
        )
        if link_err is not None:
            _record_and_raise(
                f"File-to-knowledge association failed for kb={kb_id} (status={link_status}, error={link_err})",
                {
                    "stage": "knowledge_file_add",
                    "file_id": file_id,
                    "kb_id": kb_id,
                    "pre_add_ready": pre_add_ready,
                    "file_add_status_code": link_status,
                    "file_add_ok": False,
                    "status_code": link_status,
                    "error": link_err,
                    "membership_verified": False,
                },
            )

        effective_link_status = link_status if link_status is not None else 200
        if not (200 <= effective_link_status < 300):
            _record_and_raise(
                f"File-to-knowledge association returned non-2xx HTTP {effective_link_status}",
                {
                    "stage": "knowledge_file_add",
                    "file_id": file_id,
                    "kb_id": kb_id,
                    "pre_add_ready": pre_add_ready,
                    "file_add_status_code": effective_link_status,
                    "file_add_ok": False,
                    "status_code": effective_link_status,
                    "error": f"Non-2xx HTTP status {effective_link_status}",
                    "membership_verified": False,
                },
            )

        logger.info(f"Linked file {file_id} -> knowledge {kb_id} (HTTP {effective_link_status})")

        # 5. Verify KB membership through GET /api/v1/knowledge/{kb_id}/files
        kb_files = self.get_knowledge_base_files(base, session, kb_id)
        if kb_files is None:
            _record_and_raise(
                f"Knowledge-base membership verification failed for kb={kb_id}",
                {
                    "stage": "knowledge_membership_verification",
                    "file_id": file_id,
                    "kb_id": kb_id,
                    "pre_add_ready": pre_add_ready,
                    "file_add_status_code": effective_link_status,
                    "file_add_ok": True,
                    "status_code": effective_link_status,
                    "error": "GET /api/v1/knowledge/{kb_id}/files enumeration failed or returned malformed response",
                    "membership_verified": False,
                },
            )
        if file_id not in kb_files:
            _record_and_raise(
                f"Knowledge-base membership check did not find uploaded file {file_id} in kb={kb_id}",
                {
                    "stage": "knowledge_membership_verification",
                    "file_id": file_id,
                    "kb_id": kb_id,
                    "pre_add_ready": pre_add_ready,
                    "file_add_status_code": effective_link_status,
                    "file_add_ok": True,
                    "status_code": effective_link_status,
                    "kb_file_count": len(kb_files),
                    "error": "Uploaded file ID missing from knowledge base files list",
                    "membership_verified": False,
                },
            )

        session.metadata["last_ingestion_diagnostics"] = {
            "stage": "completed",
            "file_id": file_id,
            "kb_id": kb_id,
            "pre_add_ready": pre_add_ready,
            "file_add_status_code": effective_link_status,
            "file_add_ok": True,
            "membership_verified": True,
            "kb_file_count": len(kb_files),
            "error": None,
        }
        return kb_id

    def get_file_processing_status(
        self,
        base_url: str,
        session: UserSession,
        file_id: str,
    ) -> Dict[str, Any]:
        """Inspect GET /api/v1/files/{id}/process/status without mutating state or leaking raw content."""
        base = base_url.rstrip("/")
        clean_fid = file_id.strip() if isinstance(file_id, str) else ""
        if not clean_fid:
            return {"supported": False, "status_code": None, "status": None, "error": "Invalid file_id"}

        redact_secrets = _extract_session_secrets(session)
        if hasattr(self, "_set_last_http_status"):
            self._set_last_http_status(None)
        res = self._json_request(
            f"{base}/api/v1/files/{clean_fid}/process/status",
            headers=session.headers,
        )
        rec_status = self._get_last_http_status() if hasattr(self, "_get_last_http_status") else None
        status_code, err_msg = _sanitize_response_error(
            res,
            recorded_status=rec_status,
            secrets_to_redact=redact_secrets,
        )
        if status_code in (404, 405):
            return {
                "supported": False,
                "status_code": status_code,
                "status": None,
                "error": None,
            }
        if err_msg is not None:
            return {
                "supported": True,
                "status_code": status_code,
                "status": None,
                "error": err_msg,
            }
        raw_status = res.get("status") if isinstance(res, dict) else None
        safe_status = (
            _redact_diagnostic_text(raw_status, extra_secrets=redact_secrets)[:64]
            if isinstance(raw_status, str) and raw_status.strip()
            else None
        )
        return {
            "supported": True,
            "status_code": status_code if status_code is not None else 200,
            "status": safe_status,
            "error": None,
        }

    def _wait_for_file_ready(
        self,
        base_url: str,
        session: UserSession,
        file_id: str,
        timeout: int = 60,
        poll_interval: float = 2.0,
    ) -> bool:
        """Poll GET /api/v1/files/{id}/process/status (with fallback to /api/v1/files/{id}) until completed."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if hasattr(self, "_set_last_http_status"):
                self._set_last_http_status(None)
            status_res = self._json_request(
                f"{base_url}/api/v1/files/{file_id}/process/status",
                headers=session.headers,
            )
            proc_rec_status = self._get_last_http_status() if hasattr(self, "_get_last_http_status") else None
            proc_status_code, proc_err = _sanitize_response_error(status_res, recorded_status=proc_rec_status)
            process_status_unsupported = proc_status_code in (404, 405)

            if not process_status_unsupported and proc_err is None and isinstance(status_res, dict):
                proc_status = status_res.get("status", "")
                if isinstance(proc_status, str):
                    lowered = proc_status.lower()
                    if lowered in ("completed", "ready"):
                        return True
                    if lowered in ("error", "failed"):
                        logger.warning(f"File {file_id} processing failed: {proc_status}")
                        return False
                    if lowered in ("pending", "processing"):
                        time.sleep(poll_interval)
                        continue
            elif proc_status_code in (401, 403):
                logger.warning(f"File {file_id} process status check rejected (HTTP {proc_status_code})")
                return False

            if hasattr(self, "_set_last_http_status"):
                self._set_last_http_status(None)
            res = self._json_request(
                f"{base_url}/api/v1/files/{file_id}",
                headers=session.headers,
            )
            fb_rec_status = self._get_last_http_status() if hasattr(self, "_get_last_http_status") else None
            fb_status, fb_err = _sanitize_response_error(res, recorded_status=fb_rec_status)
            if fb_err is not None or (fb_status is not None and not (200 <= fb_status < 300)):
                if fb_status in (401, 403, 404):
                    logger.warning(f"File {file_id} fallback status check rejected (HTTP {fb_status})")
                    return False
                time.sleep(poll_interval)
                continue

            data_block = res.get("data") if isinstance(res, dict) and isinstance(res.get("data"), dict) else {}
            meta_block = res.get("meta") if isinstance(res, dict) and isinstance(res.get("meta"), dict) else {}
            status = data_block.get("status") or meta_block.get("status") or ""
            if isinstance(status, str):
                lowered_fb = status.lower()
                if lowered_fb in ("completed", "ready") or (lowered_fb == "" and process_status_unsupported):
                    return True
                if lowered_fb in ("error", "failed"):
                    logger.warning(f"File {file_id} processing failed: {status}")
                    return False
            time.sleep(poll_interval)
        logger.warning(f"File {file_id} processing timed out after {timeout}s")
        return False
