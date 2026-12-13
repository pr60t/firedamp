"""
Isolated Docker Compose orchestration and ownership-verified cleanup for the Firedamp CVE lab.

Safety invariants (Section 3.3):
- All created resources carry com.firedamp.managed=true and com.firedamp.run_id=<run_id>.
- Host ports bind strictly to 127.0.0.1.
- Upstream images must resolve to immutable @sha256: digests before container launch.
- Before deleting any container, network, or volume, its run ownership is inspected and verified.
- Never runs docker system prune, global volume deletion, or unscoped deletions.
- If a resource's current-run ownership cannot be independently verified, it is preserved and reported.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import signal
import socket
import subprocess
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.engine import _SENSITIVE_PATTERNS, sanitize_sensitive_text

SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMPOSE_FILE = Path(__file__).resolve().parent / "compose.yaml"
COMPOSE_MILVUS_FILE = Path(__file__).resolve().parent / "compose.milvus.yaml"

# Explicit subprocess safety bounds for the isolated live lab
MAX_CAPTURED_OUTPUT_BYTES = 64 * 1024
# Fixed total byte budget retained per diagnostic log stream (head + tail + optional fatal excerpt)
MAX_DIAGNOSTIC_LOG_BYTES = 128 * 1024
TIMEOUT_SUBPROCESS_GRACE_SECONDS = 5
TIMEOUT_DOCKER_PULL_SECONDS = 600
TIMEOUT_COMPOSE_UP_SECONDS = 480
TIMEOUT_COMPOSE_LOGS_SECONDS = 30
TIMEOUT_DOCKER_RM_SECONDS = 120
TIMEOUT_DOCKER_INSPECT_SECONDS = 30
TIMEOUT_TELEMETRY_CMD_SECONDS = 15
TIMEOUT_DEFAULT_CMD_SECONDS = 60

_FATAL_HEADER_RE = re.compile(
    rb"(?i)(fatal error:|panic:|SIGABRT|signal 6|SIGSEGV|segmentation fault|"
    rb"Assertion .* failed|std::terminate|runtime: fatal|runtime error:)"
)


class ComposeStartupError(RuntimeError):
    """Structured failure raised when isolated Docker Compose startup fails."""

    def __init__(
        self,
        message: str,
        *,
        stage_services: List[str],
        exit_code: int,
        error_text: str,
        ps_text: str,
        logs_text: str,
        log_capture_meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.stage_services = list(stage_services)
        self.exit_code = int(exit_code)
        self.error_text = error_text
        self.ps_text = ps_text
        self.logs_text = logs_text
        self.log_capture_meta = dict(log_capture_meta or {})


@dataclass
class CleanupVerification:
    run_id: str
    project_name: str
    verified_removed_containers: List[str] = field(default_factory=list)
    verified_removed_networks: List[str] = field(default_factory=list)
    verified_removed_volumes: List[str] = field(default_factory=list)
    preserved_unverified_resources: List[Dict[str, Any]] = field(default_factory=list)
    deletion_errors: List[str] = field(default_factory=list)
    remaining_run_resources: int = 0
    cleanup_verified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "project_name": self.project_name,
            "verified_removed_containers": self.verified_removed_containers,
            "verified_removed_networks": self.verified_removed_networks,
            "verified_removed_volumes": self.verified_removed_volumes,
            "preserved_unverified_resources": self.preserved_unverified_resources,
            "deletion_errors": self.deletion_errors,
            "remaining_run_resources": self.remaining_run_resources,
            "cleanup_verified": self.cleanup_verified,
        }


@dataclass
class ImageEvictionResult:
    image_ref: str
    image_id: Optional[str] = None
    image_removed: bool = False
    image_absence_verified: bool = False
    reason: Optional[str] = None
    disk_df_before: Optional[str] = None
    disk_df_after: Optional[str] = None
    docker_df_before: Optional[str] = None
    docker_df_after: Optional[str] = None

    @property
    def removed(self) -> bool:
        """Return True only when both image removal succeeded and absence was definitively verified."""
        return bool(self.image_removed and self.image_absence_verified)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "image_ref": self.image_ref,
            "image_id": self.image_id,
            "removed": self.removed,
            "image_removed": self.image_removed,
            "image_absence_verified": self.image_absence_verified,
            "reason": self.reason,
            "disk_df_before": self.disk_df_before,
            "disk_df_after": self.disk_df_after,
            "docker_df_before": self.docker_df_before,
            "docker_df_after": self.docker_df_after,
        }


def emit_progress(stage: str, detail: str = "") -> None:
    """Emit a timestamped, flushed, sanitized progress marker."""
    ts = datetime.now(timezone.utc).isoformat()
    safe_stage = sanitize_sensitive_text(stage)
    safe_detail = sanitize_sensitive_text(detail) if detail else ""
    msg = f"[{ts}] [FIREDAMP] {safe_stage}: {safe_detail}" if safe_detail else f"[{ts}] [FIREDAMP] {safe_stage}"
    print(msg, flush=True)


def find_free_loopback_port() -> int:
    """Allocate an ephemeral TCP port bound strictly to 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def make_compose_project_name(cve_id: str, role: str, run_id: str) -> str:
    """Create a unique, lowercase Docker Compose project name scoped to one run."""
    clean_cve = re.sub(r"[^a-z0-9]+", "-", cve_id.lower()).strip("-")
    clean_role = re.sub(r"[^a-z0-9]+", "-", role.lower()).strip("-")
    clean_run = re.sub(r"[^a-z0-9]+", "-", run_id.lower()).strip("-")
    return f"firedamp-lv-{clean_cve}-{clean_role}-{clean_run}"[:63].rstrip("-")


def _timeout_for_command(cmd: List[str]) -> float:
    """Return an explicit, command-specific timeout in seconds."""
    if not cmd:
        return TIMEOUT_DEFAULT_CMD_SECONDS
    if cmd[0] in ("df", "free", "nproc"):
        return TIMEOUT_TELEMETRY_CMD_SECONDS
    if cmd[0] != "docker":
        return TIMEOUT_DEFAULT_CMD_SECONDS

    if len(cmd) >= 2 and cmd[1] == "compose":
        # Strip flags before compose subcommand ('pull', 'up', 'ps', 'logs', 'version')
        subcmd: Optional[str] = None
        i = 2
        while i < len(cmd):
            tok = cmd[i]
            if tok in ("-f", "--file", "--project-name", "--profile"):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            subcmd = tok
            break
        if subcmd == "pull":
            return TIMEOUT_DOCKER_PULL_SECONDS
        if subcmd == "up":
            return TIMEOUT_COMPOSE_UP_SECONDS
        if subcmd == "logs":
            return TIMEOUT_COMPOSE_LOGS_SECONDS
        return TIMEOUT_DEFAULT_CMD_SECONDS

    if len(cmd) >= 2 and cmd[1] == "pull":
        return TIMEOUT_DOCKER_PULL_SECONDS
    if len(cmd) >= 2 and cmd[1] in ("stats", "info"):
        return TIMEOUT_TELEMETRY_CMD_SECONDS
    if len(cmd) >= 3 and cmd[1] == "system" and cmd[2] == "df":
        return TIMEOUT_TELEMETRY_CMD_SECONDS
    if len(cmd) >= 3 and (
        (cmd[1] == "image" and cmd[2] == "rm")
        or (cmd[1] in ("network", "volume") and cmd[2] == "rm")
    ):
        return TIMEOUT_DOCKER_RM_SECONDS
    if len(cmd) >= 2 and cmd[1] in ("rm", "stop"):
        return TIMEOUT_DOCKER_RM_SECONDS
    if len(cmd) >= 2 and cmd[1] in ("ps", "inspect"):
        return TIMEOUT_DOCKER_INSPECT_SECONDS
    if len(cmd) >= 3 and (
        (cmd[1] in ("image", "network", "volume", "manifest") and cmd[2] == "inspect")
        or (cmd[1] == "buildx" and cmd[2] == "imagetools")
    ):
        return TIMEOUT_DOCKER_INSPECT_SECONDS
    return TIMEOUT_DEFAULT_CMD_SECONDS


def _decode_utf8_prefix_within(data: bytes, max_bytes: int) -> str:
    """Decode a valid UTF-8 prefix whose encoded byte length does not exceed `max_bytes`."""
    if max_bytes <= 0 or not data:
        return ""
    slice_bytes = data[:max_bytes]
    # Avoid cutting inside a multi-byte UTF-8 sequence at the end of the prefix.
    i = len(slice_bytes) - 1
    while i >= 0 and (slice_bytes[i] & 0xC0) == 0x80:
        i -= 1
    if i >= 0 and slice_bytes[i] >= 0xC0:
        b0 = slice_bytes[i]
        expected_len = 2 if (b0 & 0xE0) == 0xC0 else 3 if (b0 & 0xF0) == 0xE0 else 4
        if len(slice_bytes) - i < expected_len:
            slice_bytes = slice_bytes[:i]
    text = slice_bytes.decode("utf-8", errors="replace")
    while text and len(text.encode("utf-8")) > max_bytes:
        text = text[:-1]
    return text


def _decode_utf8_suffix_within(data: bytes, max_bytes: int) -> str:
    """Decode a valid UTF-8 suffix whose encoded byte length does not exceed `max_bytes`."""
    if max_bytes <= 0 or not data:
        return ""
    slice_bytes = data[-max_bytes:]
    idx = 0
    while idx < len(slice_bytes) and (slice_bytes[idx] & 0xC0) == 0x80:
        idx += 1
    if idx:
        slice_bytes = slice_bytes[idx:]
    text = slice_bytes.decode("utf-8", errors="replace")
    while text and len(text.encode("utf-8")) > max_bytes:
        text = text[1:]
    return text


class _StreamingSecretRedactor:
    """Bounded streaming redactor preserving chunk overlap so split secrets never escape redaction."""

    _FLUSH_THRESHOLD = 16 * 1024

    def __init__(self, sink: _BoundedHeadTailBuffer, secrets_to_redact: Optional[List[str]] = None) -> None:
        self._sink = sink
        self._secrets = [
            s for s in (secrets_to_redact or [])
            if isinstance(s, str) and len(s) >= 3
        ]
        self._max_secret_len = max((len(s) for s in self._secrets), default=0)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._pending = ""

    def _emit_prefix(self, text: str) -> None:
        if not text:
            return
        redacted = sanitize_sensitive_text(text, secrets_to_redact=self._secrets)
        self._sink.feed(redacted.encode("utf-8", errors="replace"))

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._pending += self._decoder.decode(chunk, final=False)
        self._flush_ready()

    def _flush_ready(self) -> None:
        # Hold back at least enough overlap for secrets that could span a newline or chunk boundary.
        min_holdback = max(512, self._max_secret_len + 64)
        nl_idx = self._pending.rfind("\n")
        if nl_idx >= 0:
            safe_cut = nl_idx + 1
            if self._max_secret_len > 0 and any("\n" in s for s in self._secrets):
                safe_cut = max(0, min(safe_cut, len(self._pending) - min_holdback))
            if safe_cut > 0:
                emit_text = self._pending[:safe_cut]
                self._pending = self._pending[safe_cut:]
                self._emit_prefix(emit_text)

        while len(self._pending) > self._FLUSH_THRESHOLD:
            keep = max(2048, self._max_secret_len + 256)
            cut = max(1, len(self._pending) - keep)
            # Avoid cutting inside an explicit secret or sensitive token pattern spanning `cut`.
            win_radius = max(1024, self._max_secret_len + 128)
            win_start = max(0, cut - win_radius)
            win_end = min(len(self._pending), cut + win_radius)
            window = self._pending[win_start:win_end]
            for sec in self._secrets:
                search_pos = 0
                while True:
                    rel = window.find(sec, search_pos)
                    if rel < 0:
                        break
                    abs_start = win_start + rel
                    if abs_start < cut < abs_start + len(sec) and abs_start > 0:
                        cut = abs_start
                    search_pos = rel + len(sec)
            for pat in _SENSITIVE_PATTERNS:
                for m in pat.finditer(window):
                    abs_start = win_start + m.start()
                    abs_end = win_start + m.end()
                    if abs_start < cut < abs_end and abs_start > 0:
                        cut = abs_start
            ws_pos = self._pending.rfind(" ", max(0, cut - 512), cut)
            if ws_pos > 0:
                candidate = ws_pos + 1
                # Ensure whitespace alignment doesn't step back inside a sensitive pattern.
                if all(
                    not (win_start + m.start() < candidate < win_start + m.end())
                    for pat in _SENSITIVE_PATTERNS
                    for m in pat.finditer(window)
                ):
                    cut = candidate
            emit_text = self._pending[:cut]
            self._pending = self._pending[cut:]
            self._emit_prefix(emit_text)

    def finish(self) -> None:
        self._pending += self._decoder.decode(b"", final=True)
        if self._pending:
            rem = self._pending
            self._pending = ""
            self._emit_prefix(rem)


class _BoundedHeadTailBuffer:
    """Streaming O(limit) accumulator preserving head, stream-wide fatal excerpt, and tail."""

    def __init__(self, limit: int) -> None:
        self.limit = max(0, int(limit))
        self.head_limit = self.limit // 2
        self.tail_limit = self.limit - self.head_limit
        self.head_buf = bytearray()
        self.tail_buf = bytearray()
        self.total_bytes = 0
        self._fatal_limit = min(4096, self.limit // 4) if self.limit >= 1024 else 0
        self.fatal_buf = bytearray()
        self._fatal_found = False
        self._fatal_done = False
        self._fatal_start_offset = -1
        self._fatal_match_end_offset = -1
        self._fatal_end_offset = -1
        self._scan_tail = bytearray()

    def _scan_stream_for_fatal(self, chunk: bytes, chunk_start_offset: int) -> None:
        """Scan every incoming byte sequentially (via rolling 512B overlap) for the first fatal header."""
        if self._fatal_limit <= 0 or self._fatal_done or not chunk:
            return
        if self._fatal_found:
            rem = self._fatal_limit - len(self.fatal_buf)
            if rem > 0:
                take = chunk[:rem]
                self.fatal_buf.extend(take)
                self._fatal_end_offset += len(take)
            if len(self.fatal_buf) >= self._fatal_limit:
                self._fatal_done = True
            return

        combined = bytes(self._scan_tail) + chunk
        base_offset = chunk_start_offset - len(self._scan_tail)
        match = _FATAL_HEADER_RE.search(combined)
        if match is not None:
            rel_line_start = combined.rfind(b"\n", 0, match.start()) + 1
            snippet = combined[rel_line_start : rel_line_start + self._fatal_limit]
            self._fatal_start_offset = base_offset + rel_line_start
            self._fatal_match_end_offset = base_offset + match.end()
            self.fatal_buf.extend(snippet)
            self._fatal_end_offset = self._fatal_start_offset + len(self.fatal_buf)
            self._fatal_found = True
            self._fatal_done = len(self.fatal_buf) >= self._fatal_limit
            self._scan_tail.clear()
            return
        self._scan_tail = bytearray(combined[-512:])

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        chunk_start = self.total_bytes
        self.total_bytes += len(chunk)
        if self.limit <= 0:
            return

        # Scan the complete stream sequentially so fatal headers across chunks or head/tail borders are caught.
        self._scan_stream_for_fatal(chunk, chunk_start)

        offset = 0
        if len(self.head_buf) < self.head_limit:
            need = self.head_limit - len(self.head_buf)
            self.head_buf.extend(chunk[:need])
            offset = need

        if offset >= len(chunk):
            return

        rest = chunk[offset:]
        if self.tail_limit <= 0:
            return
        if len(rest) >= self.tail_limit:
            self.tail_buf[:] = rest[-self.tail_limit :]
        else:
            self.tail_buf.extend(rest)
            if len(self.tail_buf) > self.tail_limit:
                del self.tail_buf[: len(self.tail_buf) - self.tail_limit]

    def render(self) -> Tuple[str, Dict[str, Any]]:
        if self.limit <= 0:
            return "", {
                "total_bytes": self.total_bytes,
                "byte_limit": 0,
                "truncated": self.total_bytes > 0,
                "omitted_bytes": self.total_bytes,
                "fatal_excerpt_preserved": False,
            }

        if self.total_bytes <= self.limit:
            raw = bytes(self.head_buf) + bytes(self.tail_buf)
            text = _decode_utf8_prefix_within(raw, self.limit).strip()
            return text, {
                "total_bytes": self.total_bytes,
                "byte_limit": self.limit,
                "truncated": False,
                "omitted_bytes": 0,
                "fatal_excerpt_preserved": False,
            }

        plain_tmpl = (
            "\n[LOG TRUNCATED: omitted {omitted} middle bytes "
            "(total {total} bytes, limit {limit} bytes); "
            "preserved head and tail]\n"
        )
        worst_plain = plain_tmpl.format(omitted=self.total_bytes, total=self.total_bytes, limit=self.limit)
        plain_avail = max(0, self.limit - len(worst_plain.encode("utf-8")))
        plain_head_end = plain_avail // 2
        plain_tail_start = self.total_bytes - (plain_avail - plain_head_end)

        # Check whether the first fatal header line is already wholly inside plain head or plain tail.
        header_already_kept = False
        if self._fatal_found:
            if self._fatal_match_end_offset <= plain_head_end or self._fatal_start_offset >= plain_tail_start:
                header_already_kept = True

        use_fatal_section = bool(self.fatal_buf) and self.limit >= 1024 and not header_already_kept
        fatal_str = ""
        pre_marker = ""
        if use_fatal_section:
            post_tmpl = (
                "\n[LOG TRUNCATED: omitted {omitted} middle bytes "
                "(total {total} bytes, limit {limit} bytes); "
                "preserved head, fatal excerpt, and tail]\n"
            )
            fatal_str = _decode_utf8_prefix_within(bytes(self.fatal_buf), self._fatal_limit).strip()
            pre_marker_candidate = "\n[LOG TRUNCATED: omitted middle bytes before fatal header]\n"
            # Pre-reserve worst pre_marker if bytes precede _fatal_start_offset.
            need_pre = self._fatal_start_offset > 0
            pre_marker = pre_marker_candidate if need_pre else ""
        else:
            post_tmpl = plain_tmpl

        worst_post = post_tmpl.format(omitted=self.total_bytes, total=self.total_bytes, limit=self.limit)
        fatal_bytes_len = len(fatal_str.encode("utf-8"))
        reserved = len(pre_marker.encode("utf-8")) + len(worst_post.encode("utf-8")) + fatal_bytes_len

        if reserved >= self.limit:
            compact = f"[TRUNCATED: {self.total_bytes}B > {self.limit}B limit]"
            rendered = _decode_utf8_prefix_within(compact.encode("utf-8"), self.limit)
            return rendered, {
                "total_bytes": self.total_bytes,
                "byte_limit": self.limit,
                "truncated": True,
                "omitted_bytes": max(0, self.total_bytes - len(rendered.encode("utf-8"))),
                "fatal_excerpt_preserved": False,
            }

        avail = self.limit - reserved
        head_budget = avail // 2
        tail_budget = avail - head_budget

        if use_fatal_section:
            eff_head_cap = min(head_budget, max(0, self._fatal_start_offset))
            tail_window_start = self.total_bytes - tail_budget
            if self._fatal_end_offset > tail_window_start:
                eff_tail_cap = max(0, self.total_bytes - self._fatal_end_offset)
            else:
                eff_tail_cap = tail_budget
        else:
            eff_head_cap = head_budget
            eff_tail_cap = tail_budget

        head_str = _decode_utf8_prefix_within(bytes(self.head_buf), eff_head_cap).rstrip()
        tail_str = _decode_utf8_suffix_within(bytes(self.tail_buf), eff_tail_cap).lstrip()

        if use_fatal_section and self._fatal_start_offset <= len(head_str.encode("utf-8")):
            pre_marker = "\n" if head_str else ""

        kept_content_bytes = len(head_str.encode("utf-8")) + fatal_bytes_len + len(tail_str.encode("utf-8"))
        omitted_bytes = max(0, self.total_bytes - kept_content_bytes)
        post_marker = post_tmpl.format(omitted=omitted_bytes, total=self.total_bytes, limit=self.limit)

        if use_fatal_section:
            rendered = f"{head_str}{pre_marker}{fatal_str}{post_marker}{tail_str}"
        else:
            rendered = f"{head_str}{post_marker}{tail_str}"

        if len(rendered.encode("utf-8")) > self.limit:
            rendered = _decode_utf8_prefix_within(rendered.encode("utf-8"), self.limit)

        return rendered, {
            "total_bytes": self.total_bytes,
            "byte_limit": self.limit,
            "truncated": True,
            "omitted_bytes": omitted_bytes,
            "fatal_excerpt_preserved": bool(self._fatal_found),
        }


def format_bounded_head_tail_log(
    text: str,
    max_bytes: int = MAX_DIAGNOSTIC_LOG_BYTES,
    secrets_to_redact: Optional[List[str]] = None,
) -> Tuple[str, Dict[str, Any]]:
    """Redact and format log text into a bounded head+tail excerpt with omitted-middle markers."""
    buf = _BoundedHeadTailBuffer(max_bytes)
    redactor = _StreamingSecretRedactor(buf, secrets_to_redact=secrets_to_redact)
    redactor.feed(str(text).encode("utf-8", errors="replace"))
    redactor.finish()
    return buf.render()


def _drain_pipe_tail(
    pipe: Any,
    tail_buf: bytearray,
    limit: int,
    state: Dict[str, bool],
) -> None:
    """Drain a subprocess pipe without blocking while retaining at most `limit` tail bytes."""
    try:
        while True:
            chunk = pipe.read(8192)
            if not chunk:
                break
            if limit <= 0:
                state["truncated"] = True
                continue
            if len(chunk) >= limit:
                tail_buf[:] = chunk[-limit:]
                state["truncated"] = True
            else:
                tail_buf.extend(chunk)
                if len(tail_buf) > limit:
                    del tail_buf[: len(tail_buf) - limit]
                    state["truncated"] = True
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _drain_pipe_head_tail(
    pipe: Any,
    ht_buf: _BoundedHeadTailBuffer,
    secrets_to_redact: Optional[List[str]] = None,
) -> None:
    """Drain a subprocess pipe through bounded streaming redaction into a head+tail accumulator."""
    redactor = _StreamingSecretRedactor(ht_buf, secrets_to_redact=secrets_to_redact)
    try:
        while True:
            chunk = pipe.read(8192)
            if not chunk:
                break
            redactor.feed(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            redactor.finish()
        except Exception:
            pass
        try:
            pipe.close()
        except OSError:
            pass


def _decode_bounded_stream(buf: bytearray, truncated: bool, limit: int) -> str:
    text = bytes(buf).decode("utf-8", errors="replace").strip()
    if truncated:
        notice = f"[OUTPUT TRUNCATED to last {limit} bytes]"
        return f"{notice}\n{text}" if text else notice
    return text


def _terminate_and_reap_process(proc: subprocess.Popen[bytes], grace_seconds: float) -> None:
    """Terminate a process group cleanly, escalate to SIGKILL after grace period, and reap."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass

    try:
        proc.wait(timeout=max(0.05, float(grace_seconds)))
        return
    except subprocess.TimeoutExpired:
        pass

    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.wait()


def _default_exec(
    cmd: List[str],
    env: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    max_output_bytes: int = MAX_CAPTURED_OUTPUT_BYTES,
    grace_seconds: float = TIMEOUT_SUBPROCESS_GRACE_SECONDS,
    capture_mode: str = "tail",
    secrets_to_redact: Optional[List[str]] = None,
) -> Tuple[int, str, str]:
    """Execute a subprocess with explicit timeout, process-group cleanup, and bounded capture."""
    if capture_mode not in ("tail", "head_tail"):
        raise ValueError(f"Unsupported capture_mode: {capture_mode!r}")

    effective_timeout = float(timeout) if timeout is not None else float(_timeout_for_command(cmd))
    effective_limit = max(0, int(max_output_bytes))
    resolved_secrets = list(secrets_to_redact or [])
    for env_sec in _extract_env_secrets(env):
        if env_sec not in resolved_secrets:
            resolved_secrets.append(env_sec)

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            env=env,
            start_new_session=(os.name == "posix"),
            close_fds=True,
        )
    except OSError as exc:
        return 127, "", f"COMMAND_EXEC_ERROR: {sanitize_sensitive_text(str(exc), secrets_to_redact=resolved_secrets)}"

    if capture_mode == "head_tail":
        out_ht = _BoundedHeadTailBuffer(effective_limit)
        err_ht = _BoundedHeadTailBuffer(effective_limit)
        t_out = threading.Thread(
            target=_drain_pipe_head_tail,
            args=(proc.stdout, out_ht, resolved_secrets),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_drain_pipe_head_tail,
            args=(proc.stderr, err_ht, resolved_secrets),
            daemon=True,
        )
    else:
        out_buf = bytearray()
        err_buf = bytearray()
        out_state = {"truncated": False}
        err_state = {"truncated": False}
        t_out = threading.Thread(target=_drain_pipe_tail, args=(proc.stdout, out_buf, effective_limit, out_state), daemon=True)
        t_err = threading.Thread(target=_drain_pipe_tail, args=(proc.stderr, err_buf, effective_limit, err_state), daemon=True)

    t_out.start()
    t_err.start()

    timed_out = False
    try:
        rc = proc.wait(timeout=effective_timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_and_reap_process(proc, grace_seconds=grace_seconds)
        rc = 124
    finally:
        if proc.poll() is None:
            _terminate_and_reap_process(proc, grace_seconds=grace_seconds)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        for p in (proc.stdout, proc.stderr):
            if p is not None and not p.closed:
                try:
                    p.close()
                except OSError:
                    pass

    if capture_mode == "head_tail":
        out_text, _ = out_ht.render()
        err_text, _ = err_ht.render()
    else:
        out_text = _decode_bounded_stream(out_buf, out_state["truncated"], effective_limit)
        err_text = _decode_bounded_stream(err_buf, err_state["truncated"], effective_limit)
    if timed_out:
        cmd_label = sanitize_sensitive_text(str(cmd[0])) if cmd else "unknown"
        prefix = f"COMMAND_TIMEOUT after {effective_timeout:g}s ({cmd_label})"
        err_text = f"{prefix}: {err_text}" if err_text else prefix
    return rc, out_text, err_text


def check_docker_available(exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec) -> Tuple[bool, str, str]:
    """Verify Docker CLI, Compose plugin, and daemon connectivity; return (ok, docker_version, error)."""
    rc, ver_out, ver_err = exec_fn(["docker", "--version"])
    if rc != 0:
        return False, "unavailable", ver_err or ver_out or "docker CLI not available"

    rc_c, _, err_c = exec_fn(["docker", "compose", "version"])
    if rc_c != 0:
        return False, ver_out, err_c or "docker compose plugin not available"

    rc_i, _, err_i = exec_fn(["docker", "info"])
    if rc_i != 0:
        return False, ver_out, err_i or "docker daemon unreachable"

    return True, ver_out, ""


def resolve_immutable_image_ref(
    repo: str,
    tag: str,
    pinned_digest: Optional[str] = None,
    exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
) -> Tuple[str, str]:
    """Resolve and verify an immutable repo:tag@sha256:... reference.

    If ``pinned_digest`` is provided, validates its SHA-256 format.
    Otherwise queries ``docker manifest inspect`` (and ``docker buildx imagetools inspect``
    fallback) to resolve the immutable digest from the registry or local daemon.
    Raises RuntimeError if no valid immutable digest can be obtained.
    """
    if pinned_digest:
        if not SHA256_DIGEST_RE.fullmatch(pinned_digest):
            raise ValueError(f"Invalid pinned digest format: {pinned_digest!r}")
        return f"{repo}:{tag}@{pinned_digest}", pinned_digest

    candidate = f"{repo}:{tag}"
    for cmd in (
        ["docker", "manifest", "inspect", candidate],
        ["docker", "buildx", "imagetools", "inspect", "--raw", candidate],
    ):
        rc, out, _ = exec_fn(cmd)
        if rc == 0 and out:
            try:
                manifest = json.loads(out)
            except json.JSONDecodeError:
                manifest = None
            if isinstance(manifest, dict):
                # Multi-arch manifest list: prefer linux/amd64 or current machine arch if present
                manifests = manifest.get("manifests")
                if isinstance(manifests, list) and manifests:
                    for item in manifests:
                        plat = item.get("platform", {}) if isinstance(item, dict) else {}
                        if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
                            digest = item.get("digest", "")
                            if SHA256_DIGEST_RE.fullmatch(digest):
                                return f"{repo}:{tag}@{digest}", digest
                    first_digest = manifests[0].get("digest", "") if isinstance(manifests[0], dict) else ""
                    if SHA256_DIGEST_RE.fullmatch(first_digest):
                        return f"{repo}:{tag}@{first_digest}", first_digest
                # Single-arch manifest with config/digest
                cfg = manifest.get("config")
                if isinstance(cfg, dict) and SHA256_DIGEST_RE.fullmatch(str(cfg.get("digest", ""))):
                    # Need manifest digest via --verbose if available; try inspect with verbose
                    pass

    # Try verbose manifest inspect to get the top-level Descriptor.digest
    rc_v, out_v, err_v = exec_fn(["docker", "manifest", "inspect", "-v", candidate])
    if rc_v == 0 and out_v:
        try:
            parsed = json.loads(out_v)
            entries = parsed if isinstance(parsed, list) else [parsed]
            for entry in entries:
                desc = entry.get("Descriptor", {}) if isinstance(entry, dict) else {}
                digest = desc.get("digest", "")
                plat = desc.get("platform", {}) if isinstance(desc, dict) else {}
                if plat.get("os") == "linux" and plat.get("architecture") == "amd64" and SHA256_DIGEST_RE.fullmatch(digest):
                    return f"{repo}:{tag}@{digest}", digest
            for entry in entries:
                desc = entry.get("Descriptor", {}) if isinstance(entry, dict) else {}
                digest = desc.get("digest", "")
                if SHA256_DIGEST_RE.fullmatch(digest):
                    return f"{repo}:{tag}@{digest}", digest
        except json.JSONDecodeError:
            pass

    # Fallback: pull tag then inspect RepoDigests locally
    rc_p, _, err_p = exec_fn(["docker", "pull", candidate])
    if rc_p == 0:
        rc_d, out_d, _ = exec_fn(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", candidate])
        if rc_d == 0 and out_d:
            try:
                digests = json.loads(out_d)
                for rd in digests or []:
                    if isinstance(rd, str) and "@sha256:" in rd:
                        digest = "sha256:" + rd.split("@sha256:", 1)[1]
                        if SHA256_DIGEST_RE.fullmatch(digest):
                            return f"{repo}:{tag}@{digest}", digest
            except json.JSONDecodeError:
                pass

    raise RuntimeError(
        f"Failed to resolve immutable sha256 digest for '{candidate}': {err_v or err_p or 'manifest unavailable'}"
    )


def _has_verified_ownership(labels: Dict[str, Any], project_name: str, run_id: str) -> bool:
    if not isinstance(labels, dict):
        return False
    return (
        labels.get("com.firedamp.managed") == "true"
        and labels.get("com.firedamp.run_id") == run_id
        and labels.get("com.docker.compose.project") == project_name
    )


def _list_project_resources(
    resource_type: str,
    project_name: str,
    exec_fn: Callable[..., Tuple[int, str, str]],
) -> List[str]:
    """List resource IDs/names scoped strictly to compose project label."""
    filter_expr = f"label=com.docker.compose.project={project_name}"
    if resource_type == "container":
        cmd = ["docker", "ps", "-a", "-q", "--filter", filter_expr]
    elif resource_type == "network":
        cmd = ["docker", "network", "ls", "-q", "--filter", filter_expr]
    elif resource_type == "volume":
        cmd = ["docker", "volume", "ls", "-q", "--filter", filter_expr]
    else:
        raise ValueError(f"Unsupported resource_type: {resource_type}")

    rc, out, _ = exec_fn(cmd)
    if rc != 0 or not out:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def _inspect_resource_labels(
    resource_type: str,
    resource_id: str,
    exec_fn: Callable[..., Tuple[int, str, str]],
) -> Optional[Dict[str, Any]]:
    if resource_type == "container":
        cmd = ["docker", "inspect", "--format", "{{json .Config.Labels}}", resource_id]
    elif resource_type == "network":
        cmd = ["docker", "network", "inspect", "--format", "{{json .Labels}}", resource_id]
    elif resource_type == "volume":
        cmd = ["docker", "volume", "inspect", "--format", "{{json .Labels}}", resource_id]
    else:
        raise ValueError(f"Unsupported resource_type: {resource_type}")

    rc, out, _ = exec_fn(cmd)
    if rc != 0 or not out:
        return None
    try:
        parsed = json.loads(out)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def verify_and_cleanup_project(
    project_name: str,
    run_id: str,
    exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
) -> CleanupVerification:
    """Safely stop and remove ONLY resources verified to belong to (project_name, run_id).

    Before deleting any container, network, or volume, inspects its labels to verify
    both ``com.firedamp.run_id == run_id``, ``com.firedamp.managed == "true"``, and
    ``com.docker.compose.project == project_name``. Any resource whose ownership cannot
    be verified is preserved untouched and recorded in ``preserved_unverified_resources``.
    """
    report = CleanupVerification(run_id=run_id, project_name=project_name)

    # Order: containers -> networks -> volumes
    for rtype, remove_cmd_prefix, removed_list in (
        ("container", ["docker", "rm", "-f"], report.verified_removed_containers),
        ("network", ["docker", "network", "rm"], report.verified_removed_networks),
        ("volume", ["docker", "volume", "rm"], report.verified_removed_volumes),
    ):
        resource_ids = _list_project_resources(rtype, project_name, exec_fn)
        for rid in resource_ids:
            labels = _inspect_resource_labels(rtype, rid, exec_fn)
            if not _has_verified_ownership(labels or {}, project_name, run_id):
                report.preserved_unverified_resources.append(
                    {
                        "type": rtype,
                        "id": rid,
                        "reason": "Ownership labels could not be independently verified for current run",
                    }
                )
                continue

            if rtype == "container":
                exec_fn(["docker", "stop", "-t", "5", rid])

            rc, _, err = exec_fn(remove_cmd_prefix + [rid])
            if rc == 0:
                removed_list.append(rid)
            else:
                report.deletion_errors.append(f"{rtype}:{rid}: {err or 'removal failed'}")

    # Re-verify remaining resources belonging strictly to this run_id
    remaining = 0
    for rtype in ("container", "network", "volume"):
        left = _list_project_resources(rtype, project_name, exec_fn)
        for rid in left:
            labels = _inspect_resource_labels(rtype, rid, exec_fn)
            if _has_verified_ownership(labels or {}, project_name, run_id):
                remaining += 1
    report.remaining_run_resources = remaining
    report.cleanup_verified = (
        remaining == 0
        and len(report.deletion_errors) == 0
        and len(report.preserved_unverified_resources) == 0
    )
    return report


def capture_resource_telemetry(
    project_name: Optional[str] = None,
    exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
) -> Dict[str, Any]:
    """Capture low-overhead sanitized disk, memory, Docker storage, and container telemetry."""
    def _run_text(cmd: List[str]) -> Optional[str]:
        try:
            rc, out, _ = exec_fn(cmd)
        except (OSError, subprocess.SubprocessError):
            return None
        if rc == 0 and out:
            return sanitize_sensitive_text(out)
        return None

    telemetry: Dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "disk_root": _run_text(["df", "-h", "/"]),
        "disk_docker": _run_text(["df", "-h", "/var/lib/docker"]),
        "memory": _run_text(["free", "-h"]),
        "nproc": _run_text(["nproc"]) or str(os.cpu_count() or "unknown"),
        "docker_driver": _run_text(["docker", "info", "--format", "{{.Driver}}"]),
        "docker_system_df": _run_text(["docker", "system", "df"]),
    }
    if project_name:
        telemetry["containers"] = _run_text([
            "docker",
            "ps",
            "-a",
            "--filter",
            f"label=com.docker.compose.project={project_name}",
            "--format",
            "{{.Names}}\t{{.State}}\t{{.Status}}",
        ])
        try:
            rc_ids, out_ids, _ = exec_fn([
                "docker",
                "ps",
                "-q",
                "--filter",
                f"label=com.docker.compose.project={project_name}",
            ])
        except (OSError, subprocess.SubprocessError):
            rc_ids, out_ids = 1, ""
        cids = [line.strip() for line in out_ids.splitlines() if line.strip()] if rc_ids == 0 and out_ids else []
        if cids:
            telemetry["container_stats"] = _run_text([
                "docker",
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.CPUPerc}}",
                *cids,
            ])
        else:
            telemetry["container_stats"] = None
    return telemetry


def _format_compact_telemetry(sample: Dict[str, Any]) -> str:
    """Format a compact one-line summary of disk, RAM, Docker store, and container health."""
    disk_line = (sample.get("disk_root") or "").splitlines()[-1] if sample.get("disk_root") else "n/a"
    mem_line = ""
    if sample.get("memory"):
        mem_lines = sample["memory"].splitlines()
        mem_line = mem_lines[1] if len(mem_lines) > 1 else mem_lines[0]
    df_lines = (sample.get("docker_system_df") or "").splitlines()
    df_summary = "; ".join(line.strip() for line in df_lines[1:] if line.strip()) or "n/a"
    health = "; ".join((sample.get("containers") or "").splitlines()) or "none"
    stats = "; ".join((sample.get("container_stats") or "").splitlines()) or "none"
    return sanitize_sensitive_text(
        f"disk=[{disk_line}] mem=[{mem_line or 'n/a'}] docker_df=[{df_summary}] "
        f"containers=[{health}] stats=[{stats}]"
    )


class ResourceTelemetrySampler:
    """Low-overhead periodic telemetry sampler streaming host and container metrics."""

    def __init__(
        self,
        project_name: Optional[str] = None,
        interval_seconds: float = 25.0,
        exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
        samples_out: Optional[List[Dict[str, Any]]] = None,
        emit_fn: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.project_name = project_name
        self.interval_seconds = max(0.05, float(interval_seconds))
        self.exec_fn = exec_fn
        self.samples: List[Dict[str, Any]] = samples_out if samples_out is not None else []
        self._emit_fn = emit_fn or emit_progress
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def sample_once(self) -> Dict[str, Any]:
        sample = capture_resource_telemetry(project_name=self.project_name, exec_fn=self.exec_fn)
        self.samples.append(sample)
        self._emit_fn("Telemetry sample", _format_compact_telemetry(sample))
        return sample

    def safe_sample_once(self) -> Optional[Dict[str, Any]]:
        """Sample telemetry without masking or suppressing caller control flow/errors."""
        try:
            return self.sample_once()
        except Exception as exc:
            self._emit_fn("Telemetry sample error", sanitize_sensitive_text(exc))
            return None

    def _run(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            self.safe_sample_once()

    def __enter__(self) -> "ResourceTelemetrySampler":
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


_AMBIGUOUS_INSPECT_ERROR_MARKERS = (
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "error during connect",
    "permission denied",
    "operation not permitted",
    "access denied",
    "unauthorized",
    "forbidden",
    "connection refused",
    "connection reset",
    "broken pipe",
    "dial unix",
    "no such file or directory",
    "context deadline exceeded",
    "context canceled",
    "command_timeout",
    "command_exec_error",
    "i/o timeout",
    "timed out",
    "tls:",
    "command not found",
    "executable file not found",
)

_DEFINITIVE_IMAGE_NOT_FOUND_RE = re.compile(
    r"(?:^|\b)(?:error(?:\s+response\s+from\s+daemon)?:\s*)?"
    r"(?:no\s+such\s+image\b|image\s+not\s+found\b|image\s+\S+\s*:?\s*not\s+found\b)",
    re.IGNORECASE,
)


def _classify_image_inspect_absence(
    rc: int,
    out: str,
    err: str,
    expected_image_id: str,
) -> Tuple[str, str]:
    """Fail-closed classification of post-removal `docker image inspect` output.

    Returns ``("absent" | "present" | "ambiguous", reason)``. Never treats a
    generic nonzero exit code as proof that the image was removed.
    """
    out_s = (out or "").strip()
    err_s = (err or "").strip()
    combined = "\n".join(part for part in (err_s, out_s) if part).strip()
    combined_lower = combined.lower()

    if rc == 0:
        if SHA256_DIGEST_RE.fullmatch(out_s) or (expected_image_id and out_s == expected_image_id):
            return (
                "present",
                f"Target image ID {out_s} remains present in Docker store after image removal",
            )
        return (
            "ambiguous",
            f"Malformed output from post-removal docker image inspect (rc=0): "
            f"{sanitize_sensitive_text(combined or '<empty>')}",
        )

    if rc == 124:
        return (
            "ambiguous",
            f"Docker image inspection timed out (rc={rc}); refusing to assume absence: "
            f"{sanitize_sensitive_text(combined or '<empty>')}",
        )

    if SHA256_DIGEST_RE.fullmatch(out_s) or (expected_image_id and expected_image_id in out_s):
        return (
            "present",
            f"Target image ID {expected_image_id} remains present in inspect output (rc={rc}): "
            f"{sanitize_sensitive_text(combined)}",
        )

    if any(marker in combined_lower for marker in _AMBIGUOUS_INSPECT_ERROR_MARKERS):
        return (
            "ambiguous",
            f"Docker inspection error prevented verifying image absence (rc={rc}): "
            f"{sanitize_sensitive_text(combined)}",
        )

    if out_s and out_s != "[]" and out_s != err_s and not _DEFINITIVE_IMAGE_NOT_FOUND_RE.search(out_s):
        return (
            "ambiguous",
            f"Malformed stdout during post-removal docker image inspect (rc={rc}): "
            f"{sanitize_sensitive_text(combined)}",
        )

    if _DEFINITIVE_IMAGE_NOT_FOUND_RE.search(combined):
        return ("absent", "")

    return (
        "ambiguous",
        f"Unrecognized post-removal docker image inspect result (rc={rc}); "
        f"refusing to assume absence: {sanitize_sensitive_text(combined or '<empty>')}",
    )


def evict_target_image(
    image_ref: str,
    project_name: Optional[str] = None,
    cleanup_verified: Optional[bool] = None,
    exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
) -> ImageEvictionResult:
    """Safely inspect, remove, and fail-closed verify absence of one target Docker image.

    Records disk and Docker storage metrics before/after without claiming physical disk
    reclamation solely because the target image ID is absent (shared layers may remain).
    """
    def _opt_output(cmd: List[str]) -> Optional[str]:
        rc_m, out_m, _ = exec_fn(cmd)
        if rc_m == 0 and out_m:
            return sanitize_sensitive_text(out_m)
        return None

    if not isinstance(image_ref, str) or not image_ref.strip():
        return ImageEvictionResult(
            image_ref=str(image_ref),
            image_removed=False,
            image_absence_verified=False,
            reason="Invalid target image reference for eviction",
        )
    clean_ref = image_ref.strip()

    if cleanup_verified is not True:
        return ImageEvictionResult(
            image_ref=clean_ref,
            image_removed=False,
            image_absence_verified=False,
            reason="Refusing image eviction: scoped container/network/volume cleanup was not explicitly verified",
        )

    if project_name:
        remaining_containers = _list_project_resources("container", project_name, exec_fn)
        if remaining_containers:
            return ImageEvictionResult(
                image_ref=clean_ref,
                image_removed=False,
                image_absence_verified=False,
                reason=f"Refusing image eviction: run-scoped container(s) remain ({len(remaining_containers)})",
            )

    rc_anc, out_anc, err_anc = exec_fn(["docker", "ps", "-a", "-q", "--filter", f"ancestor={clean_ref}"])
    if rc_anc != 0:
        return ImageEvictionResult(
            image_ref=clean_ref,
            image_removed=False,
            image_absence_verified=False,
            reason=f"Refusing image eviction: failed to verify image container references: {sanitize_sensitive_text(err_anc)}",
        )
    if out_anc.strip():
        return ImageEvictionResult(
            image_ref=clean_ref,
            image_removed=False,
            image_absence_verified=False,
            reason="Refusing image eviction: one or more existing containers still reference target image",
        )

    rc_id, out_id, err_id = exec_fn(["docker", "image", "inspect", "--format", "{{.Id}}", clean_ref])
    image_id = out_id.strip() if rc_id == 0 and out_id.strip() else None
    if not image_id:
        return ImageEvictionResult(
            image_ref=clean_ref,
            image_removed=False,
            image_absence_verified=False,
            reason=f"Failed to inspect target image ID prior to eviction: {sanitize_sensitive_text(err_id or out_id)}",
        )

    disk_before = _opt_output(["df", "-h", "/"])
    docker_before = _opt_output(["docker", "system", "df"])

    rc_rm, out_rm, err_rm = exec_fn(["docker", "image", "rm", clean_ref])
    if rc_rm != 0:
        return ImageEvictionResult(
            image_ref=clean_ref,
            image_id=image_id,
            image_removed=False,
            image_absence_verified=False,
            reason=f"Failed to remove target image '{clean_ref}' (rc={rc_rm}): {sanitize_sensitive_text(err_rm or out_rm)}",
            disk_df_before=disk_before,
            docker_df_before=docker_before,
        )

    rc_chk, out_chk, err_chk = exec_fn(["docker", "image", "inspect", "--format", "{{.Id}}", image_id])
    absence_state, absence_reason = _classify_image_inspect_absence(rc_chk, out_chk, err_chk, image_id)

    # If resolve_immutable_image_ref used `docker pull <repo>:<tag>`, the local store
    # may hold both `<repo>:<tag>@sha256:...` and `<repo>:<tag>` pointing to image_id.
    # Only remove `<repo>:<tag>` if it resolves to the exact same image_id.
    if absence_state == "present" and "@sha256:" in clean_ref:
        tag_ref = clean_ref.split("@sha256:", 1)[0]
        rc_tag_id, out_tag_id, _ = exec_fn(["docker", "image", "inspect", "--format", "{{.Id}}", tag_ref])
        if rc_tag_id == 0 and out_tag_id.strip() == image_id:
            exec_fn(["docker", "image", "rm", tag_ref])
            rc_chk, out_chk, err_chk = exec_fn(["docker", "image", "inspect", "--format", "{{.Id}}", image_id])
            absence_state, absence_reason = _classify_image_inspect_absence(rc_chk, out_chk, err_chk, image_id)

    disk_after = _opt_output(["df", "-h", "/"])
    docker_after = _opt_output(["docker", "system", "df"])

    if absence_state != "absent":
        return ImageEvictionResult(
            image_ref=clean_ref,
            image_id=image_id,
            image_removed=(absence_state != "present"),
            image_absence_verified=False,
            reason=absence_reason,
            disk_df_before=disk_before,
            disk_df_after=disk_after,
            docker_df_before=docker_before,
            docker_df_after=docker_after,
        )

    return ImageEvictionResult(
        image_ref=clean_ref,
        image_id=image_id,
        image_removed=True,
        image_absence_verified=True,
        disk_df_before=disk_before,
        disk_df_after=disk_after,
        docker_df_before=docker_before,
        docker_df_after=docker_after,
    )


_TRUNCATED_META_RE = re.compile(
    r"\[LOG TRUNCATED: omitted (?P<omitted>\d+) middle bytes \(total (?P<total>\d+) bytes, limit (?P<limit>\d+) bytes\);"
)


def _extract_env_secrets(env: Optional[Dict[str, str]]) -> List[str]:
    """Collect explicit secret values from Compose environment dictionaries for log redaction."""
    if not env:
        return []
    secrets_list: List[str] = []
    explicit_keys = (
        "MINIO_SECRET_KEY",
        "MINIO_SECRET_ACCESS_KEY",
        "WEBUI_SECRET_KEY",
    )
    for k in explicit_keys:
        val = env.get(k)
        if isinstance(val, str) and len(val) >= 3 and val not in secrets_list:
            secrets_list.append(val)
    for k in ("MINIO_ACCESS_KEY", "MINIO_ACCESS_KEY_ID"):
        val = env.get(k)
        if isinstance(val, str) and len(val) >= 3 and val != "minioadmin" and val not in secrets_list:
            secrets_list.append(val)
    for k, val in env.items():
        if not isinstance(k, str) or not isinstance(val, str) or len(val) < 3:
            continue
        upper = k.upper()
        if upper.endswith(("_SECRET", "_SECRET_KEY", "_PASSWORD", "_TOKEN", "_API_KEY", "_PRIVATE_KEY")):
            if val not in secrets_list:
                secrets_list.append(val)
    return secrets_list


def _normalize_bounded_logs(
    combined: str,
    max_bytes: int,
    secrets_to_redact: Optional[List[str]] = None,
) -> Tuple[str, Dict[str, Any]]:
    raw_bytes = combined.encode("utf-8", errors="replace")
    m = _TRUNCATED_META_RE.search(combined)
    if m and len(raw_bytes) <= max_bytes:
        # Run redaction as a defensive check without letting a fragment slip if already pre-redacted.
        safe = sanitize_sensitive_text(combined, secrets_to_redact=secrets_to_redact)
        return safe, {
            "total_bytes": int(m.group("total")),
            "byte_limit": int(m.group("limit")),
            "truncated": True,
            "omitted_bytes": int(m.group("omitted")),
            "fatal_excerpt_preserved": (
                "preserved head, fatal excerpt, and tail" in safe
                or _FATAL_HEADER_RE.search(safe.encode("utf-8", errors="replace")) is not None
            ),
        }
    return format_bounded_head_tail_log(
        combined,
        max_bytes=max_bytes,
        secrets_to_redact=secrets_to_redact,
    )


def _collect_and_raise_compose_error(
    *,
    base_cmd: List[str],
    stage_services: List[str],
    rc_up: int,
    out_up: str,
    err_up: str,
    merged_env: Dict[str, str],
    exec_fn: Callable[..., Tuple[int, str, str]],
    sampler: Optional[ResourceTelemetrySampler] = None,
    max_log_bytes: int = MAX_DIAGNOSTIC_LOG_BYTES,
) -> None:
    """Collect bounded sanitized diagnostics independently and raise ComposeStartupError."""
    secrets_list = _extract_env_secrets(merged_env)
    orig_err_raw = err_up or out_up or f"docker compose up exited with rc={rc_up}"

    ps_raw = ""
    try:
        _, ps_out, ps_err = exec_fn(base_cmd + ["ps"], env=merged_env)
        ps_raw = ps_out or ps_err
    except Exception as ps_exc:
        ps_raw = f"ps-diag-error: {ps_exc}"

    logs_cmd = base_cmd + ["logs", "--no-color", "--timestamps", *stage_services]
    capture_ok = True
    capture_error = ""
    raw_logs = ""
    log_meta: Dict[str, Any] = {
        "command": " ".join(logs_cmd),
        "byte_limit": max_log_bytes,
        "truncated": False,
        "omitted_bytes": 0,
        "total_bytes": 0,
        "fatal_excerpt_preserved": False,
    }

    try:
        if exec_fn is _default_exec:
            rc_logs, logs_out, logs_err = _default_exec(
                logs_cmd,
                env=merged_env,
                timeout=TIMEOUT_COMPOSE_LOGS_SECONDS,
                max_output_bytes=max_log_bytes,
                capture_mode="head_tail",
                secrets_to_redact=secrets_list,
            )
        else:
            rc_logs, logs_out, logs_err = exec_fn(logs_cmd, env=merged_env)

        log_meta["rc"] = rc_logs
        if rc_logs == 124 or "COMMAND_TIMEOUT" in str(logs_err):
            capture_ok = False
            capture_error = str(logs_err) or f"incomplete_capture: docker compose logs timed out (rc={rc_logs})"
            combined = "\n".join(part for part in (logs_out, capture_error) if part)
        elif rc_logs != 0:
            capture_ok = False
            detail = str(logs_err).strip()
            capture_error = (
                f"incomplete_capture: docker compose logs exited with rc={rc_logs}"
                + (f": {detail}" if detail else "")
            )
            combined = (
                f"{logs_out}\n[incomplete log capture: {capture_error}]"
                if logs_out
                else capture_error
            )
        else:
            combined = (
                f"{logs_out}\n[docker compose stderr]\n{logs_err}"
                if (logs_out and logs_err)
                else (logs_out or logs_err or "")
            )
        raw_logs, rendered_meta = _normalize_bounded_logs(
            combined,
            max_bytes=max_log_bytes,
            secrets_to_redact=secrets_list,
        )
        log_meta.update(rendered_meta)
    except Exception as logs_exc:
        capture_ok = False
        capture_error = f"logs-diag-error: {logs_exc}"
        raw_logs = sanitize_sensitive_text(capture_error, secrets_to_redact=secrets_list)

    if sampler is not None:
        sampler.safe_sample_once()

    safe_err = sanitize_sensitive_text(orig_err_raw, secrets_to_redact=secrets_list)
    safe_ps = sanitize_sensitive_text(ps_raw, secrets_to_redact=secrets_list)
    safe_logs = sanitize_sensitive_text(raw_logs, secrets_to_redact=secrets_list)
    safe_capture_err = sanitize_sensitive_text(capture_error, secrets_to_redact=secrets_list) if capture_error else ""
    log_meta["capture_ok"] = capture_ok
    if safe_capture_err:
        log_meta["capture_error"] = safe_capture_err

    scope_label = f" for {stage_services}" if stage_services else ""
    diag_parts = [f"err={safe_err}", f"ps={safe_ps}", f"logs={safe_logs}"]
    if not capture_ok and safe_capture_err and safe_capture_err not in safe_logs:
        diag_parts.append(f"logs_diag_error={safe_capture_err}")
    raise ComposeStartupError(
        f"docker compose up failed{scope_label} (rc={rc_up}): {' '.join(diag_parts)}",
        stage_services=stage_services,
        exit_code=rc_up,
        error_text=safe_err,
        ps_text=safe_ps,
        logs_text=safe_logs,
        log_capture_meta=log_meta,
    )


def _run_staged_compose_up(
    base_cmd: List[str],
    profiles: List[str],
    project_name: str,
    merged_env: Dict[str, str],
    exec_fn: Callable[..., Tuple[int, str, str]],
    telemetry_samples: Optional[List[Dict[str, Any]]] = None,
    sampler_interval_seconds: float = 25.0,
    max_log_bytes: int = MAX_DIAGNOSTIC_LOG_BYTES,
) -> None:
    """Pull images and start compose services with staged readiness checks and periodic telemetry."""
    with ResourceTelemetrySampler(
        project_name=project_name,
        interval_seconds=sampler_interval_seconds,
        exec_fn=exec_fn,
        samples_out=telemetry_samples,
    ) as sampler:
        emit_progress("Image pulls", f"Pulling images for {project_name}")
        rc_pull, out_pull, err_pull = exec_fn(base_cmd + ["pull"], env=merged_env)
        if rc_pull != 0:
            sampler.safe_sample_once()
            secrets_list = _extract_env_secrets(merged_env)
            raise RuntimeError(
                f"docker compose pull failed (rc={rc_pull}): {sanitize_sensitive_text(err_pull or out_pull, secrets_to_redact=secrets_list)}"
            )
        sampler.safe_sample_once()

        emit_progress("Compose project creation", f"Launching containers for {project_name}")
        if "milvus" in profiles:
            for stage_services, ready_markers in (
                (["mock-llm", "minio", "etcd"], ("MinIO readiness", "etcd readiness")),
                (["milvus-standalone"], ("Milvus readiness",)),
                (["openwebui"], ()),
            ):
                rc_up, out_up, err_up = exec_fn(
                    base_cmd + ["up", "-d", "--no-build", "--wait", *stage_services],
                    env=merged_env,
                )
                if rc_up != 0:
                    _collect_and_raise_compose_error(
                        base_cmd=base_cmd,
                        stage_services=stage_services,
                        rc_up=rc_up,
                        out_up=out_up,
                        err_up=err_up,
                        merged_env=merged_env,
                        exec_fn=exec_fn,
                        sampler=sampler,
                        max_log_bytes=max_log_bytes,
                    )
                for marker in ready_markers:
                    emit_progress(marker, f"Confirmed healthy for {project_name}")
        else:
            rc_up, out_up, err_up = exec_fn(base_cmd + ["up", "-d", "--no-build", "--wait"], env=merged_env)
            if rc_up != 0:
                _collect_and_raise_compose_error(
                    base_cmd=base_cmd,
                    stage_services=[],
                    rc_up=rc_up,
                    out_up=out_up,
                    err_up=err_up,
                    merged_env=merged_env,
                    exec_fn=exec_fn,
                    sampler=sampler,
                    max_log_bytes=max_log_bytes,
                )


def start_compose_stack(
    project_name: str,
    env_vars: Dict[str, str],
    profiles: Optional[List[str]] = None,
    compose_file: Path = COMPOSE_FILE,
    extra_compose_files: Optional[List[Path]] = None,
    exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
    telemetry_samples: Optional[List[Dict[str, Any]]] = None,
    sampler_interval_seconds: float = 25.0,
) -> None:
    """Start an isolated Docker Compose stack with explicit project name and profiles."""
    merged_env = os.environ.copy()
    merged_env.update(env_vars)

    base_cmd = ["docker", "compose", "-f", str(compose_file)]
    for extra_file in extra_compose_files or []:
        base_cmd.extend(["-f", str(extra_file)])
    base_cmd.extend(["--project-name", project_name])
    prof_list = list(profiles or [])
    for prof in prof_list:
        base_cmd.extend(["--profile", prof])

    if exec_fn is _default_exec:
        _run_staged_compose_up(
            base_cmd=base_cmd,
            profiles=prof_list,
            project_name=project_name,
            merged_env=merged_env,
            exec_fn=exec_fn,
            telemetry_samples=telemetry_samples,
            sampler_interval_seconds=sampler_interval_seconds,
        )
        return

    rc, out, err = exec_fn(base_cmd + ["up", "-d", "--wait"], env=merged_env)
    if rc != 0:
        secrets_list = _extract_env_secrets(merged_env)
        safe_err = sanitize_sensitive_text(err, secrets_to_redact=secrets_list) if err else ""
        safe_out = sanitize_sensitive_text(out, secrets_to_redact=secrets_list) if out else ""
        if safe_err and safe_out and safe_out not in safe_err:
            detail = f"{safe_err} | stdout: {safe_out}"
        else:
            detail = safe_err or safe_out
        raise RuntimeError(f"docker compose up failed (rc={rc}): {detail}")


def fetch_mock_llm_diagnostics(
    project_name: str,
    *,
    env_vars: Optional[Dict[str, str]] = None,
    profiles: Optional[List[str]] = None,
    compose_file: Path = COMPOSE_FILE,
    extra_compose_files: Optional[List[Path]] = None,
    exec_fn: Callable[..., Tuple[int, str, str]] = _default_exec,
) -> Optional[Dict[str, Any]]:
    """Read safe in-memory mock-llm embedding counters via compose exec without host ports."""
    merged_env = os.environ.copy()
    if env_vars:
        merged_env.update(env_vars)

    cmd = ["docker", "compose", "-f", str(compose_file)]
    for extra_file in extra_compose_files or []:
        cmd.extend(["-f", str(extra_file)])
    cmd.extend(["--project-name", project_name])
    for prof in profiles or []:
        cmd.extend(["--profile", prof])
    cmd.extend([
        "exec",
        "-T",
        "mock-llm",
        "python3",
        "-c",
        "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:18000/status', timeout=3).read().decode('utf-8'))",
    ])
    try:
        rc, out, _ = exec_fn(cmd, env=merged_env)
    except Exception:
        return None
    if rc != 0 or not out:
        return None
    try:
        payload = json.loads(out.strip())
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    emb = payload.get("embedding_diagnostics")
    if not isinstance(emb, dict):
        return None
    return {
        "request_count": int(emb.get("request_count", 0)),
        "success_count": int(emb.get("success_count", 0)),
        "error_count": int(emb.get("error_count", 0)),
        "input_count": int(emb.get("input_count", 0)),
        "input_lengths": [int(x) for x in emb.get("input_lengths", []) if isinstance(x, int) and not isinstance(x, bool)][:64],
        "min_input_length": emb.get("min_input_length") if isinstance(emb.get("min_input_length"), int) else None,
        "max_input_length": emb.get("max_input_length") if isinstance(emb.get("max_input_length"), int) else None,
        "vector_dimensions": [int(x) for x in emb.get("vector_dimensions", []) if isinstance(x, int) and not isinstance(x, bool)][:16],
    }
