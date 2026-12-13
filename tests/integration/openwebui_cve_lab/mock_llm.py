#!/usr/bin/env python3
"""
Deterministic local OpenAI-compatible LLM & Embeddings mock server.

Used inside isolated Docker Compose lab networks so Open WebUI RAG indexing
and chat completion pipelines (CVE-2026-44560, CVE-2026-45398, CVE-2026-54019)
run deterministically with zero external API calls and zero HuggingFace downloads.
"""

from __future__ import annotations

from collections import deque
import argparse
import hashlib
import json
import math
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Deque, Dict, List, Optional, Set

EMBEDDING_DIM = 384
CANARY_RE = re.compile(r"CANARY-FRDP-[A-Za-z0-9\-]+")
_SERVER_COUNTERS_LOCK = threading.Lock()


class EmbeddingDiagnosticCounters:
    """Thread-safe in-memory counters for mock embedding requests without raw text or vectors."""

    def __init__(self, max_recorded_lengths: int = 64) -> None:
        self._lock = threading.Lock()
        self._request_count = 0
        self._success_count = 0
        self._error_count = 0
        self._input_count = 0
        self._input_lengths: Deque[int] = deque(maxlen=max_recorded_lengths)
        self._min_input_length: Optional[int] = None
        self._max_input_length: Optional[int] = None
        self._vector_dimensions: Set[int] = set()

    def record_embedding(
        self,
        *,
        success: bool,
        input_lengths: Optional[List[int]] = None,
        vector_dim: Optional[int] = None,
    ) -> None:
        with self._lock:
            self._request_count += 1
            if success:
                self._success_count += 1
            else:
                self._error_count += 1
            for length in input_lengths or []:
                if isinstance(length, int) and length >= 0:
                    self._input_count += 1
                    self._input_lengths.append(length)
                    if self._min_input_length is None or length < self._min_input_length:
                        self._min_input_length = length
                    if self._max_input_length is None or length > self._max_input_length:
                        self._max_input_length = length
            if isinstance(vector_dim, int) and vector_dim > 0 and len(self._vector_dimensions) < 16:
                self._vector_dimensions.add(vector_dim)

    def snapshot(self) -> Dict[str, Any]:
        """Return a read-only copy of safe aggregate counters (no text or vector values)."""
        with self._lock:
            return {
                "request_count": self._request_count,
                "success_count": self._success_count,
                "error_count": self._error_count,
                "input_count": self._input_count,
                "input_lengths": list(self._input_lengths),
                "min_input_length": self._min_input_length,
                "max_input_length": self._max_input_length,
                "vector_dimensions": sorted(self._vector_dimensions),
            }


def get_server_embedding_diagnostics(server: Any) -> Dict[str, Any]:
    """Read-only accessor returning embedding diagnostics attached to a mock HTTP server."""
    with _SERVER_COUNTERS_LOCK:
        counters = getattr(server, "embedding_counters", None)
        if not isinstance(counters, EmbeddingDiagnosticCounters):
            counters = EmbeddingDiagnosticCounters()
            setattr(server, "embedding_counters", counters)
    return counters.snapshot()


def deterministic_embedding(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """Generate a deterministic, non-zero unit-norm embedding vector for text."""
    raw = text.encode("utf-8", errors="replace")
    vals: List[float] = [0.65]  # Positive anchor ensures consistent cosine ranking on small fixtures
    counter = 0
    while len(vals) < dim:
        digest = hashlib.sha256(raw + counter.to_bytes(4, "big")).digest()
        for idx in range(0, len(digest), 2):
            if len(vals) >= dim:
                break
            chunk = int.from_bytes(digest[idx : idx + 2], "big")
            vals.append((chunk / 32767.5) - 1.0)
        counter += 1
    norm = math.sqrt(sum(v * v for v in vals)) or 1.0
    return [round(v / norm, 6) for v in vals]


def deterministic_chat_reply(messages: List[Dict[str, Any]]) -> str:
    """Return a deterministic assistant completion echoing any injected RAG context."""
    joined_parts: List[str] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content", "")
        if isinstance(content, str):
            joined_parts.append(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    joined_parts.append(part["text"])
    full_text = "\n".join(joined_parts)
    canaries = sorted(set(CANARY_RE.findall(full_text)))
    if canaries:
        return f"Deterministic context verification: {' '.join(canaries)}"
    return "I do not have access to any confidential documents matching that request."


class DeterministicOpenAIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _get_counters(self) -> EmbeddingDiagnosticCounters:
        with _SERVER_COUNTERS_LOCK:
            counters = getattr(self.server, "embedding_counters", None)
            if not isinstance(counters, EmbeddingDiagnosticCounters):
                counters = EmbeddingDiagnosticCounters()
                setattr(self.server, "embedding_counters", counters)
            return counters

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress verbose access logs containing prompt bodies
        return

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/health", "/v1/health"):
            self._send_json(200, {"status": "ok"})
            return
        if path in ("/status", "/v1/status", "/diagnostics"):
            self._send_json(
                200,
                {
                    "status": "ok",
                    "embedding_diagnostics": self._get_counters().snapshot(),
                },
            )
            return
        if path in ("/v1/models", "/models"):
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": [
                        {
                            "id": "llama3:8b",
                            "object": "model",
                            "created": 1700000000,
                            "owned_by": "firedamp-deterministic-local",
                        },
                        {
                            "id": "firedamp-deterministic-model",
                            "object": "model",
                            "created": 1700000000,
                            "owned_by": "firedamp-deterministic-local",
                        },
                    ],
                },
            )
            return
        self._send_json(404, {"error": {"message": f"Unknown path: {path}"}})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        is_embedding_path = path in ("/v1/embeddings", "/embeddings")
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except Exception:
            if is_embedding_path:
                try:
                    self._get_counters().record_embedding(success=False)
                except Exception:
                    pass
            self._send_json(400, {"error": {"message": "Invalid JSON body"}})
            return

        if is_embedding_path:
            if not isinstance(data, dict):
                try:
                    self._get_counters().record_embedding(success=False)
                except Exception:
                    pass
                self._send_json(400, {"error": {"message": "Invalid JSON object body"}})
                return
            raw_input = data.get("input", "")
            if isinstance(raw_input, str):
                inputs = [raw_input]
            elif isinstance(raw_input, list):
                inputs = [str(item) for item in raw_input]
            else:
                inputs = [str(raw_input)]
            items = [
                {
                    "object": "embedding",
                    "index": idx,
                    "embedding": deterministic_embedding(text),
                }
                for idx, text in enumerate(inputs)
            ]
            try:
                self._get_counters().record_embedding(
                    success=True,
                    input_lengths=[len(text) for text in inputs],
                    vector_dim=len(items[0]["embedding"]) if items else EMBEDDING_DIM,
                )
            except Exception:
                pass
            self._send_json(
                200,
                {
                    "object": "list",
                    "data": items,
                    "model": data.get("model", "text-embedding-deterministic"),
                    "usage": {"prompt_tokens": len(inputs), "total_tokens": len(inputs)},
                },
            )
            return

        if path in ("/v1/chat/completions", "/chat/completions"):
            messages = data.get("messages", [])
            if not isinstance(messages, list):
                messages = []
            reply = deterministic_chat_reply(messages)
            self._send_json(
                200,
                {
                    "id": "chatcmpl-firedamp-deterministic",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": data.get("model", "llama3:8b"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": reply},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
                },
            )
            return

        self._send_json(404, {"error": {"message": f"Unknown endpoint: {path}"}})


def main() -> None:
    parser = argparse.ArgumentParser(description="Firedamp Deterministic Local LLM/Embedding Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=18000, help="Port (default: 18000)")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), DeterministicOpenAIHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
