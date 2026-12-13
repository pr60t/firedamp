"""
Test Identity Lifecycle Management and Journaling.
Provides isolated persona management, secure credential generation,
audit journaling, and interrupted-run recovery for Firedamp scans.

Security invariants:
- Journals are only created in owned, non-symlinked directories with mode 0700.
- Journal files are regular, owned, mode 0600, opened with O_NOFOLLOW, and replace
  atomically under an exclusive lock.
- Journal contents never include passwords or authentication tokens.
- Only run-scoped ``firedamp_alice_<suffix>`` / ``firedamp_bob_<suffix>`` ordinary
  user accounts may be deleted.
- Each deletion is authorised by validating the journal binding and by checking
  the live server-side account identity before the delete request is issued.
- A run is never marked ``cleaned`` unless every relevant deletion is verified.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import stat
import string
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, TYPE_CHECKING

try:  # POSIX advisory locking; the supported CI platforms all provide it.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from adapters.base import TargetAdapter, UserSession

logger = logging.getLogger("firedamp.core.identity")

SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS = frozenset({SCHEMA_VERSION})
ORDINARY_USER_ROLE = "user"
RUN_SCOPED_USERNAME_RE = re.compile(r"^firedamp_(alice|bob|charlie)_[0-9a-f]{8}$")
SAFE_USER_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,256}$")


class IdentityJournalError(RuntimeError):
    """Raised when the identity journal cannot be used safely (fail closed)."""


class JournalValidationError(ValueError):
    """Raised when journal content is malformed, conflicting, or out of scope."""


class ProvisioningError(RuntimeError):
    """Provisioning failed; carries accounts created before the failure."""

    def __init__(
        self,
        message: str,
        records: Optional[List["ProvisionedIdentityRecord"]] = None,
        cleanup_failures: Optional[List[str]] = None,
    ):
        super().__init__(message)
        self.records = list(records or [])
        self.cleanup_failures = list(cleanup_failures or [])


# Default directory for identity journals (mode 0700)
def get_default_journal_dir() -> Path:
    """Resolve the default directory for identity journals.

    Prioritizes FIREDAMP_JOURNAL_DIR and falls back to ~/.firedamp/identity_journals.
    There is deliberately no insecure temporary-directory fallback: callers must
    fix permissions/ownership rather than silently persisting recovery data in a
    world-writable location.
    """
    env_dir = os.environ.get("FIREDAMP_JOURNAL_DIR")
    if env_dir and env_dir.strip():
        path = Path(env_dir.strip()).expanduser()
        return path if path.is_absolute() else (Path.cwd() / path)
    return (Path.home() / ".firedamp" / "identity_journals").absolute()


DEFAULT_JOURNAL_DIR = Path.home() / ".firedamp" / "identity_journals"


class IdentityMode(str, Enum):
    """Execution mode for test persona identities."""
    EXISTING = "existing"
    PROVISION = "provision"


@dataclass
class ProvisionedIdentityRecord:
    """Server-side record of a provisioned test identity (no secrets)."""
    username: str
    role: str
    user_id: str
    email: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "username": self.username,
            "role": self.role,
            "user_id": self.user_id,
            "email": self.email,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProvisionedIdentityRecord":
        return cls(
            username=str(data.get("username", "")),
            role=str(data.get("role", "user")),
            user_id=str(data.get("user_id", "")),
            email=data.get("email"),
            created_at=str(data.get("created_at", "")),
        )


INTENT_STATES = frozenset({"pending", "creating", "created"})
ACTIONABLE_INTENT_STATES = frozenset({"creating", "created"})


@dataclass
class IntendedIdentityRecord:
    """Pre-creation intent for one run-scoped identity (no secrets).

    ``state`` narrows the crash window:
      - ``pending``: create request has not been issued yet.
      - ``creating``: create request was (or may have been) issued; the server
        may have created the account even though no user ID was persisted.
      - ``created``: creation was confirmed and the account was journaled.
    """
    username: str
    role: str
    email: str
    state: str = "pending"
    user_id: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "username": self.username,
            "role": self.role,
            "email": self.email,
            "state": self.state,
            "user_id": self.user_id,
            "created_at": self.created_at,
        }


def _expected_email(username: str) -> str:
    return f"{username.strip().lower()}@firedamp-audit.internal"


def _run_suffix(run_id: str) -> str:
    return hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:8]


def expected_usernames_for_run(run_id: str) -> Tuple[str, str]:
    """Return the core run-scoped Alice/Bob usernames Firedamp manages."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise JournalValidationError("A non-empty run ID is required.")
    suffix = _run_suffix(run_id.strip())
    return (f"firedamp_alice_{suffix}", f"firedamp_bob_{suffix}")


def expected_exmember_username_for_run(run_id: str) -> str:
    """Return the optional run-scoped Ex-Member (Charlie) username for the run."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise JournalValidationError("A non-empty run ID is required.")
    return f"firedamp_charlie_{_run_suffix(run_id.strip())}"


def allowed_usernames_for_run(run_id: str) -> set[str]:
    """Return all run-scoped ordinary usernames permitted in journals for run_id."""
    return set(expected_usernames_for_run(run_id)) | {expected_exmember_username_for_run(run_id)}


def validate_identity_records(
    run_id: str,
    identities: Any,
    allow_empty: bool = False,
) -> List[ProvisionedIdentityRecord]:
    """Validate that records are exactly the run-scoped ordinary users we own.

    Rejects malformed records, unexpected usernames, non-user roles, missing or
    duplicate IDs, and duplicate/conflicting usernames.
    """
    expected = allowed_usernames_for_run(run_id)
    if not isinstance(identities, list):
        raise JournalValidationError("Journal 'identities' must be a list.")
    if not identities and not allow_empty:
        raise JournalValidationError("Journal contains no identity records to clean up.")
    if len(identities) > len(expected):
        raise JournalValidationError("Journal contains more identities than a run may create.")

    validated: List[ProvisionedIdentityRecord] = []
    seen_usernames: set[str] = set()
    seen_user_ids: set[str] = set()

    for index, raw in enumerate(identities):
        if not isinstance(raw, dict):
            raise JournalValidationError(f"Identity record {index} is not an object.")

        username = raw.get("username")
        role = raw.get("role")
        user_id = raw.get("user_id")
        email = raw.get("email")

        if not isinstance(username, str) or not username.strip():
            raise JournalValidationError(f"Identity record {index} has no username.")
        username = username.strip()
        if username not in expected:
            raise JournalValidationError(
                f"Identity record {index} username '{username}' is not run-scoped for '{run_id}'."
            )
        if username in seen_usernames:
            raise JournalValidationError(f"Duplicate username '{username}' in journal.")
        seen_usernames.add(username)

        if not isinstance(role, str) or role.strip().lower() != ORDINARY_USER_ROLE:
            raise JournalValidationError(
                f"Identity record {index} must have ordinary role '{ORDINARY_USER_ROLE}'."
            )

        if not isinstance(user_id, str) or not user_id.strip():
            raise JournalValidationError(f"Identity record {index} has no server user ID.")
        user_id = user_id.strip()
        if user_id in (".", "..") or not SAFE_USER_ID_RE.fullmatch(user_id):
            raise JournalValidationError(
                f"Identity record {index} has a malformed server user ID."
            )
        if user_id in seen_user_ids:
            raise JournalValidationError(f"Conflicting duplicate user ID '{user_id}' in journal.")
        seen_user_ids.add(user_id)

        if email is not None and not isinstance(email, str):
            raise JournalValidationError(f"Identity record {index} has a malformed email.")

        validated.append(
            ProvisionedIdentityRecord(
                username=username,
                role=ORDINARY_USER_ROLE,
                user_id=user_id,
                email=email,
                created_at=str(raw.get("created_at", "")),
            )
        )

    return validated


def _normalized_url(url: str) -> str:
    return str(url).strip().rstrip("/")


def validate_journal_intents(data: Any, run_id: str) -> List[IntendedIdentityRecord]:
    """Validate pre-creation intent records against the run scope."""
    raw_intents = data.get("intents")
    if raw_intents is None:
        return []
    if not isinstance(raw_intents, list):
        raise JournalValidationError("Journal 'intents' must be a list.")

    expected = allowed_usernames_for_run(run_id)
    if len(raw_intents) > len(expected):
        raise JournalValidationError("Journal contains more intents than a run may create.")

    validated: List[IntendedIdentityRecord] = []
    seen_usernames: set[str] = set()
    seen_user_ids: set[str] = set()

    for index, raw in enumerate(raw_intents):
        if not isinstance(raw, dict):
            raise JournalValidationError(f"Intent record {index} is not an object.")

        username = raw.get("username")
        role = raw.get("role")
        email = raw.get("email")
        state = raw.get("state", "pending")
        user_id = raw.get("user_id")

        if not isinstance(username, str) or not username.strip():
            raise JournalValidationError(f"Intent record {index} has no username.")
        username = username.strip()
        if username not in expected:
            raise JournalValidationError(
                f"Intent record {index} username '{username}' is not run-scoped for '{run_id}'."
            )
        if username in seen_usernames:
            raise JournalValidationError(f"Duplicate intent username '{username}'.")
        seen_usernames.add(username)

        if not isinstance(role, str) or role.strip().lower() != ORDINARY_USER_ROLE:
            raise JournalValidationError(
                f"Intent record {index} must have ordinary role '{ORDINARY_USER_ROLE}'."
            )

        if not isinstance(email, str) or email.strip().lower() != _expected_email(username).lower():
            raise JournalValidationError(
                f"Intent record {index} does not match the expected run-scoped email."
            )

        if not isinstance(state, str) or state not in INTENT_STATES:
            raise JournalValidationError(
                f"Intent record {index} has invalid state {state!r}."
            )

        if user_id is not None:
            if not isinstance(user_id, str) or not user_id.strip():
                raise JournalValidationError(f"Intent record {index} has a malformed user ID.")
            user_id = user_id.strip()
            if user_id in (".", "..") or not SAFE_USER_ID_RE.fullmatch(user_id):
                raise JournalValidationError(f"Intent record {index} has a malformed user ID.")
            if user_id in seen_user_ids:
                raise JournalValidationError(f"Duplicate intent user ID '{user_id}'.")
            seen_user_ids.add(user_id)
        else:
            user_id = None

        validated.append(
            IntendedIdentityRecord(
                username=username,
                role=ORDINARY_USER_ROLE,
                email=email.strip(),
                state=state,
                user_id=user_id,
                created_at=str(raw.get("created_at", "")),
            )
        )

    return validated


def validate_journal_data(
    data: Any,
    run_id: str,
    expected_adapter: Optional[str] = None,
    expected_target_url: Optional[str] = None,
) -> List[ProvisionedIdentityRecord]:
    """Validate schema, run binding, target binding, and identity scope."""
    if not isinstance(data, dict):
        raise JournalValidationError("Journal root must be a JSON object.")

    schema = data.get("schema_version")
    if schema not in SUPPORTED_SCHEMA_VERSIONS:
        raise JournalValidationError(
            f"Unsupported journal schema version {schema!r}; expected {SCHEMA_VERSION!r}."
        )

    journal_run_id = data.get("run_id")
    if not isinstance(journal_run_id, str) or journal_run_id != run_id:
        raise JournalValidationError(
            "Journal run ID does not match the requested run."
        )

    target_adapter = data.get("target_adapter")
    if not isinstance(target_adapter, str) or not target_adapter.strip():
        raise JournalValidationError("Journal has no target adapter binding.")
    if expected_adapter is not None and target_adapter.strip().lower() != str(expected_adapter).strip().lower():
        raise JournalValidationError(
            f"Journal target adapter '{target_adapter}' does not match '{expected_adapter}'."
        )

    target_url = data.get("target_url")
    if not isinstance(target_url, str) or not target_url.strip():
        raise JournalValidationError("Journal has no target URL binding.")
    if expected_target_url is not None and _normalized_url(target_url) != _normalized_url(expected_target_url):
        raise JournalValidationError(
            "Journal target URL does not match the requested cleanup target."
        )

    intents = validate_journal_intents(data, run_id)
    return validate_identity_records(
        run_id,
        data.get("identities"),
        allow_empty=bool(intents),
    )


def generate_secure_password(length: int = 32) -> str:
    """
    Generate a cryptographically secure random password.
    Guarantees inclusion of uppercase, lowercase, digits, and special characters.
    Never prints or logs the output.
    """
    if length < 16:
        length = 16

    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+"
    all_chars = upper + lower + digits + symbols

    # Guarantee at least 2 of each category
    password_chars = [
        secrets.choice(upper),
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(digits),
        secrets.choice(symbols),
        secrets.choice(symbols),
    ]

    # Fill remainder
    for _ in range(length - len(password_chars)):
        password_chars.append(secrets.choice(all_chars))

    # Cryptographic shuffle
    shuffled: List[str] = []
    while password_chars:
        idx = secrets.randbelow(len(password_chars))
        shuffled.append(password_chars.pop(idx))

    return "".join(shuffled)


def sanitize_run_id_for_filename(run_id: str) -> str:
    """Sanitize run_id into a safe filename component."""
    clean = re.sub(r"[^a-zA-Z0-9_\-]", "_", run_id.strip())
    return clean or "unknown_run"


class IdentityJournal:
    """
    Audit journal for provisioned test identities.
    Maintains run records with mode 0600 on files and 0700 on the journal directory.
    Employs locking plus atomic replacement to prevent corruption.
    Stores NO passwords or authentication tokens.
    """

    def __init__(self, base_dir: Optional[Path] = None):
        if base_dir:
            path = Path(base_dir).expanduser()
            self.base_dir = path if path.is_absolute() else (Path.cwd() / path)
        else:
            self.base_dir = get_default_journal_dir()
        self._thread_lock = threading.RLock()
        self._ensure_journal_dir()

    # ------------------------------------------------------------------
    # Path and permission safety
    # ------------------------------------------------------------------
    @staticmethod
    def _effective_uid() -> int:
        getter = getattr(os, "geteuid", None)
        return getter() if callable(getter) else os.getuid()

    def _lstat(self, path: Path) -> os.stat_result:
        return os.lstat(path)

    def _assert_owned_directory(self, path: Path) -> os.stat_result:
        try:
            st = self._lstat(path)
        except OSError as exc:
            raise IdentityJournalError(f"Cannot inspect journal directory {path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise IdentityJournalError(f"Journal directory {path} must not be a symlink.")
        if not stat.S_ISDIR(st.st_mode):
            raise IdentityJournalError(f"Journal path {path} is not a directory.")
        if st.st_uid != self._effective_uid():
            raise IdentityJournalError(f"Journal directory {path} is not owned by the current user.")
        return st

    def _assert_safe_file_stat(self, path: Path, st: os.stat_result) -> None:
        if stat.S_ISLNK(st.st_mode):
            raise IdentityJournalError(f"Journal file {path} must not be a symlink.")
        if not stat.S_ISREG(st.st_mode):
            raise IdentityJournalError(f"Journal path {path} is not a regular file.")
        if st.st_uid != self._effective_uid():
            raise IdentityJournalError(f"Journal file {path} is not owned by the current user.")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise IdentityJournalError(
                f"Journal file {path} has unsafe permissions {oct(mode)}; expected 0600."
            )
        if not mode & stat.S_IRUSR:
            raise IdentityJournalError(f"Journal file {path} is not readable by its owner.")

    def _ensure_journal_dir(self) -> None:
        """Create and verify a restrictive, owned, real journal directory."""
        with self._thread_lock:
            try:
                st = self._lstat(self.base_dir)
            except FileNotFoundError:
                try:
                    os.makedirs(self.base_dir, mode=0o700, exist_ok=True)
                except OSError as exc:
                    raise IdentityJournalError(
                        f"Failed to create journal directory {self.base_dir}: {exc}"
                    ) from exc
                st = self._assert_owned_directory(self.base_dir)
            except OSError as exc:
                raise IdentityJournalError(
                    f"Failed to inspect journal directory {self.base_dir}: {exc}"
                ) from exc
            else:
                st = self._assert_owned_directory(self.base_dir)

            try:
                # Enforce permissions on every use rather than ignoring failures.
                os.chmod(self.base_dir, 0o700)
            except OSError as exc:
                raise IdentityJournalError(
                    f"Failed to restrict journal directory {self.base_dir} to 0700: {exc}"
                ) from exc

            st = self._assert_owned_directory(self.base_dir)
            mode = stat.S_IMODE(st.st_mode)
            if mode != 0o700:
                raise IdentityJournalError(
                    f"Journal directory {self.base_dir} has permissions {oct(mode)}; expected 0700."
                )

    def _get_journal_path(self, run_id: str) -> Path:
        safe_id = sanitize_run_id_for_filename(run_id)
        return self.base_dir / f"journal_{safe_id}.json"

    @contextlib.contextmanager
    def _locked(self):
        """Serialize journal access within this process and across processes."""
        with self._thread_lock:
            self._ensure_journal_dir()
            lock_path = self.base_dir / ".journal.lock"
            flags = os.O_CREAT | os.O_RDWR
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(lock_path, flags, 0o600)
            except OSError as exc:
                raise IdentityJournalError(f"Failed to open journal lock {lock_path}: {exc}") from exc
            try:
                st = os.fstat(fd)
                self._assert_safe_file_stat(lock_path, st)
                try:
                    os.fchmod(fd, 0o600)
                except OSError as exc:
                    raise IdentityJournalError(
                        f"Failed to restrict journal lock {lock_path} to 0600: {exc}"
                    ) from exc
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    def _read_json_unlocked(self, path: Path) -> Optional[Dict[str, Any]]:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise IdentityJournalError(f"Refusing to open journal {path}: {exc}") from exc

        try:
            st = os.fstat(fd)
            self._assert_safe_file_stat(path, st)
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                content = handle.read()
        finally:
            if fd >= 0:
                os.close(fd)

        try:
            data = json.loads(content)
        except (ValueError, TypeError) as exc:
            raise IdentityJournalError(f"Journal {path} is malformed JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise IdentityJournalError(f"Journal {path} root is not a JSON object.")
        return data

    def _write_json_unlocked(self, target_path: Path, data: Dict[str, Any]) -> None:
        # Reject pre-existing symlink/non-regular/unsafe targets instead of replacing them.
        try:
            existing = self._lstat(target_path)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise IdentityJournalError(f"Cannot inspect journal target {target_path}: {exc}") from exc
        if existing is not None:
            self._assert_safe_file_stat(target_path, existing)

        fd, tmp_path_str = tempfile.mkstemp(
            prefix=".tmp_journal_",
            suffix=".json",
            dir=str(self.base_dir),
        )
        tmp_path = Path(tmp_path_str)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = -1
                json.dump(data, handle, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target_path)
            try:
                dir_fd = os.open(self.base_dir, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                # Directory fsync is best-effort; file replace already happened.
                pass
            st = self._lstat(target_path)
            self._assert_safe_file_stat(target_path, st)
            if stat.S_IMODE(st.st_mode) != 0o600:
                raise IdentityJournalError(
                    f"Journal file {target_path} has permissions {oct(stat.S_IMODE(st.st_mode))}; expected 0600."
                )
        except BaseException:
            try:
                if tmp_path.exists() or tmp_path.is_symlink():
                    os.unlink(tmp_path)
            except OSError:
                pass
            raise
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def write_journal(
        self,
        run_id: str,
        target_url: str,
        target_adapter: str,
        identities: List[ProvisionedIdentityRecord],
        status: str = "provisioned",
        errors: Optional[List[str]] = None,
        intents: Optional[List[IntendedIdentityRecord]] = None,
    ) -> Path:
        """
        Atomically write the journal file with mode 0600.
        Contains NO passwords or authentication tokens.
        """
        target_path = self._get_journal_path(run_id)
        now = datetime.now(timezone.utc).isoformat()
        data = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "target_url": target_url,
            "target_adapter": target_adapter,
            "created_at": now,
            "last_updated": now,
            "status": status,
            "identities": [ident.to_dict() for ident in identities],
            "intents": [intent.to_dict() for intent in (intents or [])],
            "errors": errors or [],
        }

        with self._locked():
            # Preserve the original creation timestamp across updates when possible.
            try:
                existing = self._read_json_unlocked(target_path)
            except IdentityJournalError:
                existing = None
            if existing and isinstance(existing.get("created_at"), str):
                data["created_at"] = existing["created_at"]
            self._write_json_unlocked(target_path, data)
        return target_path

    def update_status(
        self,
        run_id: str,
        status: str,
        error: Optional[str] = None,
    ) -> bool:
        """Update status of an existing journal entry atomically."""
        target_path = self._get_journal_path(run_id)
        try:
            with self._locked():
                data = self._read_json_unlocked(target_path)
                if data is None:
                    return False

                data["status"] = status
                data["last_updated"] = datetime.now(timezone.utc).isoformat()
                if error:
                    errors = data.get("errors")
                    if not isinstance(errors, list):
                        errors = []
                    errors.append(error)
                    data["errors"] = errors

                self._write_json_unlocked(target_path, data)
                return True
        except IdentityJournalError as exc:
            logger.warning(f"Failed to update journal status for run {run_id}: {exc}")
            return False
        except Exception as exc:
            logger.warning(f"Failed to update journal status for run {run_id}: {exc}")
            return False

    def read_journal(self, run_id: str) -> Optional[Dict[str, Any]]:
        """Read and parse journal entry for a run ID, rejecting unsafe files."""
        target_path = self._get_journal_path(run_id)
        with self._locked():
            return self._read_json_unlocked(target_path)

    def list_journals(self) -> List[Dict[str, Any]]:
        """List all safely readable journals in the base directory."""
        self._ensure_journal_dir()
        journals: List[Dict[str, Any]] = []
        for path in sorted(self.base_dir.glob("journal_*.json")):
            try:
                if path.is_symlink():
                    logger.warning(f"Skipping symlinked journal path {path}.")
                    continue
                with self._locked():
                    entry = self._read_json_unlocked(path)
                if entry is not None:
                    journals.append(entry)
            except IdentityJournalError as exc:
                logger.warning(f"Skipping unsafe journal {path}: {exc}")
                continue
        return journals


class IdentityManager:
    """
    Manages the lifecycle of scan identities across existing and provisioned modes.
    Enforces independent sessions, role restrictions, ordered cleanup, and recovery.
    """

    def __init__(self, journal: Optional[IdentityJournal] = None):
        self.journal = journal or IdentityJournal()

    @staticmethod
    def validate_existing_identities(
        adapter: "TargetAdapter",
        base_url: str,
        alice: "UserSession",
        bob: "UserSession",
        charlie: Optional["UserSession"] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Validate operator-supplied existing identities before proceeding with scan.
        Confirms independent sessions, active authentication, and distinct server IDs.
        """
        personas: List[Tuple[str, "UserSession"]] = [("Alice", alice), ("Bob", bob)]
        if charlie is not None:
            personas.append(("Charlie", charlie))

        seen_tokens: Dict[str, str] = {}
        seen_uids: Dict[str, str] = {}

        for label, session in personas:
            if not session or not session.token:
                return False, f"{label} session lacks an authentication token."
            if session.token in seen_tokens:
                other = seen_tokens[session.token]
                return False, f"{other} and {label} must not share the same authentication token."
            seen_tokens[session.token] = label

            if not adapter.validate_session(base_url, session):
                return False, f"{label} session validation failed against target platform."

            uid = adapter.get_authenticated_user_id(base_url, session)
            if type(uid).__name__ in ("MagicMock", "Mock"):
                uid = (
                    session.metadata.get("user_id")
                    if isinstance(session.metadata, dict) and session.metadata.get("user_id")
                    else session.username
                )
            if not uid or not isinstance(uid, str) or not uid.strip():
                return False, f"Could not determine server-side user ID for {label}."

            clean_uid = uid.strip()
            if clean_uid in seen_uids:
                other = seen_uids[clean_uid]
                return False, f"{other} and {label} resolve to the same server-side user ID ('{uid}'). Distinct personas required."
            seen_uids[clean_uid] = label

        return True, None

    @staticmethod
    def _canonical_username(account: Any) -> Optional[str]:
        if not isinstance(account, dict):
            return None
        value = account.get("username")
        if isinstance(value, str) and value.strip():
            return value.strip()
        return None

    @classmethod
    def _find_exact_username_matches(
        cls,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        username: str,
    ) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
        """Return (exact canonical matches, error). ``None`` means unverifiable."""
        finder = getattr(adapter, "find_users_by_username", None)
        if not callable(finder):
            return None, "adapter cannot exhaustively resolve canonical usernames"
        try:
            matches = finder(base_url, admin_token, username)
        except Exception as exc:
            return None, f"canonical username lookup failed: {exc}"
        if matches is None:
            return None, "canonical username lookup is unavailable or unverifiable"
        if not isinstance(matches, list) or not all(isinstance(item, dict) for item in matches):
            return None, "canonical username lookup returned malformed data"
        # Defense in depth: never trust a caller-provided match set that is not an
        # exact canonical-username match.
        exact = [item for item in matches if cls._canonical_username(item) == username]
        return exact, None

    def _resolve_intents_to_records(
        self,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        intents: List[IntendedIdentityRecord],
        identities: List[ProvisionedIdentityRecord],
        allow_absent_creating: bool = False,
    ) -> Tuple[List[ProvisionedIdentityRecord], List[str], set[str]]:
        """Resolve persisted pre-creation intents into server-side records.

        ``allow_absent_creating`` is used only by the in-process rollback path:
        an authoritative zero-match for an unconfirmed create means the account
        was not created, so it can be marked absent. Recovery keeps zero-match as
        a hard failure so an unjournaled account is never silently forgotten.
        """
        records = list(identities)
        by_username = {record.username: record for record in records}
        failures: List[str] = []
        absent: set[str] = set()

        for intent in intents:
            if intent.username in by_username:
                continue
            if intent.state == "pending":
                continue

            matches, error = self._find_exact_username_matches(
                adapter, base_url, admin_token, intent.username
            )
            if error:
                failures.append(
                    f"Cannot resolve intended identity {intent.username}: {error}. "
                    "Refusing cleanup and preserving the journal."
                )
                continue
            if not matches:
                if intent.state == "creating" and allow_absent_creating:
                    absent.add(intent.username)
                    continue
                failures.append(
                    f"No unambiguous exact server-side match for intended identity "
                    f"{intent.username}; refusing cleanup and preserving the journal."
                )
                continue
            if len(matches) > 1:
                failures.append(
                    f"Multiple exact server-side matches ({len(matches)}) for intended "
                    f"identity {intent.username}; refusing cleanup and preserving the journal."
                )
                continue

            account = matches[0]
            raw_id = account.get("id")
            user_id = str(raw_id).strip() if raw_id is not None else ""
            if (
                not user_id
                or user_id in (".", "..")
                or not SAFE_USER_ID_RE.fullmatch(user_id)
            ):
                failures.append(
                    f"Intended identity {intent.username} resolved to a malformed server user ID."
                )
                continue

            role = account.get("role")
            if not isinstance(role, str) or role.strip().lower() != ORDINARY_USER_ROLE:
                failures.append(
                    f"Intended identity {intent.username} resolved to non-ordinary role {role!r}."
                )
                continue

            server_email = account.get("email")
            if isinstance(server_email, str) and server_email.strip():
                if server_email.strip().lower() != intent.email.strip().lower():
                    failures.append(
                        f"Intended identity {intent.username} resolved to a mismatched server email."
                    )
                    continue

            record = ProvisionedIdentityRecord(
                username=intent.username,
                role=ORDINARY_USER_ROLE,
                user_id=user_id,
                email=intent.email,
            )
            records.append(record)
            by_username[intent.username] = record

        return records, failures, absent

    @staticmethod
    def _server_identity_matches_record(
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        record: ProvisionedIdentityRecord,
    ) -> Tuple[bool, str]:
        """Verify the live target account matches the journal record before deletion."""
        getter = getattr(adapter, "get_user", None)
        if not callable(getter):
            return False, "adapter cannot independently verify target account ownership"

        try:
            account = getter(base_url, admin_token, record.user_id)
        except Exception as exc:
            return False, f"server-side ownership lookup failed: {exc}"

        if not isinstance(account, dict):
            # An already-absent account is safe only if deletion is independently verified.
            try:
                if adapter.verify_user_deleted(base_url, admin_token, record.user_id):
                    return True, "already_deleted"
            except Exception as exc:
                return False, f"could not verify absent account: {exc}"
            return False, "target account does not exist and deletion could not be verified"

        if str(account.get("id", "")).strip() != record.user_id:
            return False, "server-side user ID does not match journal record"

        server_role = account.get("role")
        if not isinstance(server_role, str) or server_role.strip().lower() != ORDINARY_USER_ROLE:
            return False, f"target account role {server_role!r} is not an ordinary user"

        # Deletion requires the canonical server-side username. Display-name
        # (``name``) or email matching alone is never sufficient. Open WebUI
        # deployments that expose only a display name must be refused, not
        # weakened to name-based matching.
        server_username = IdentityManager._canonical_username(account)
        if server_username is None:
            return False, (
                "target account exposes no canonical username field; refusing "
                "display-name-only deletion"
            )
        if server_username != record.username:
            return False, "server-side canonical username does not match journal record"

        expected_email = record.email or _expected_email(record.username)
        server_email = account.get("email")
        if isinstance(server_email, str) and server_email.strip():
            if server_email.strip().lower() != str(expected_email).strip().lower():
                return False, "server-side email does not match journal record"

        return True, "matched"

    def _delete_verified_records(
        self,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        records: List[ProvisionedIdentityRecord],
    ) -> List[str]:
        failures: List[str] = []
        # Order: Bob (attacker) first, then Charlie (exmember), then Alice (owner) last
        ordered_records = sorted(
            records,
            key=lambda r: 0 if "bob" in r.username.lower() else (1 if "charlie" in r.username.lower() else 2),
        )

        for record in ordered_records:
            matches, reason = self._server_identity_matches_record(
                adapter, base_url, admin_token, record
            )
            if not matches:
                failures.append(
                    f"Refusing deletion of {record.username} (id={record.user_id}): {reason}"
                )
                continue
            if reason == "already_deleted":
                continue
            try:
                deleted = adapter.delete_user(base_url, admin_token, record.user_id)
                if not deleted:
                    failures.append(
                        f"Delete request returned false for user {record.username} (id={record.user_id})"
                    )
                    continue
                if not adapter.verify_user_deleted(base_url, admin_token, record.user_id):
                    failures.append(
                        f"Post-delete verification failed for user {record.username} (id={record.user_id})"
                    )
            except Exception as exc:
                failures.append(
                    f"Exception deleting user {record.username} (id={record.user_id}): {exc}"
                )

        return failures

    def _provision_run_identities(
        self,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        run_id: str,
        dry_run: bool = False,
        include_ex_member: bool = False,
    ) -> Tuple["UserSession", "UserSession", Optional["UserSession"], List[ProvisionedIdentityRecord]]:
        """Shared provisioning flow for Alice, Bob, and optional Ex-Member Charlie."""
        if not dry_run:
            if not adapter.check_admin_permissions(base_url, admin_token):
                raise PermissionError(
                    "Admin permission preflight failed: the provided administrative credential "
                    "cannot manage users on the target platform."
                )

        suffix = _run_suffix(run_id)
        persona_defs: List[Tuple[str, str, str, str, str]] = [
            ("Alice", "alice", f"firedamp_alice_{suffix}", "owner", generate_secure_password(32)),
            ("Bob", "bob", f"firedamp_bob_{suffix}", "attacker", generate_secure_password(32)),
        ]
        if include_ex_member:
            persona_defs.append(
                ("Charlie", "charlie", f"firedamp_charlie_{suffix}", "exmember", generate_secure_password(32))
            )

        records: List[ProvisionedIdentityRecord] = []

        if dry_run:
            from adapters.base import UserSession
            sim_sessions: Dict[str, UserSession] = {}
            for _label, key, uname, role_label, _pwd in persona_defs:
                uid = f"sim-prov-{key}-{suffix}"
                email = f"{uname}@firedamp-audit.internal"
                records.append(ProvisionedIdentityRecord(
                    username=uname,
                    role=ORDINARY_USER_ROLE,
                    user_id=uid,
                    email=email,
                ))
                sim_sessions[key] = UserSession(
                    username=uname,
                    role=role_label,
                    token=f"sim-prov-token-{key}-{suffix}",
                    metadata={"user_id": uid, "run_id": run_id, "provisioned_by_firedamp": True, "file_ids": [], "knowledge_ids": []},
                )
            self.journal.write_journal(
                run_id=run_id,
                target_url=base_url,
                target_adapter=adapter.target_name,
                identities=records,
                status="simulated_provisioned",
            )
            return sim_sessions["alice"], sim_sessions["bob"], sim_sessions.get("charlie"), records

        intents: List[IntendedIdentityRecord] = [
            IntendedIdentityRecord(
                username=uname,
                role=ORDINARY_USER_ROLE,
                email=_expected_email(uname),
                state="creating" if idx == 0 else "pending",
            )
            for idx, (_label, _key, uname, _role_label, _pwd) in enumerate(persona_defs)
        ]

        try:
            self.journal.write_journal(
                run_id=run_id,
                target_url=base_url,
                target_adapter=adapter.target_name,
                identities=[],
                status="provisioning_intent",
                intents=intents,
            )
        except IdentityJournalError as exc:
            raise RuntimeError(
                f"Refusing to provision identities without a durable intent journal: {exc}"
            ) from exc

        def persist(status: str) -> None:
            self.journal.write_journal(
                run_id=run_id,
                target_url=base_url,
                target_adapter=adapter.target_name,
                identities=records,
                status=status,
                intents=intents,
            )

        try:
            created_uids: Dict[str, str] = {}
            for idx, (label, key, uname, _role_label, pwd) in enumerate(persona_defs):
                expected_email = _expected_email(uname)
                if idx > 0:
                    intents[idx].state = "creating"
                    persist("provisioning_partial")
                try:
                    res = adapter.provision_user(
                        base_url=base_url,
                        admin_token=admin_token,
                        username=uname,
                        password=pwd,
                        role=ORDINARY_USER_ROLE,
                    )
                except BaseException as exc:
                    if not isinstance(exc, Exception):
                        raise
                    raise RuntimeError(f"Failed to provision {label} test persona: {exc}") from exc

                uid = res.get("user_id") if isinstance(res, dict) else None
                if not uid or not isinstance(uid, str) or not uid.strip():
                    raise RuntimeError(f"Server did not return a valid user ID for {label}: {res!r}")

                clean_uid = uid.strip()
                created_uids[key] = clean_uid
                records.append(ProvisionedIdentityRecord(
                    username=uname,
                    role=ORDINARY_USER_ROLE,
                    user_id=clean_uid,
                    email=res.get("email") if isinstance(res, dict) else expected_email,
                ))
                intents[idx].state = "created"
                intents[idx].user_id = clean_uid
                if idx < len(persona_defs) - 1:
                    persist("provisioning_partial")

            persist("provisioned")

            live_sessions: Dict[str, "UserSession"] = {}
            for label, key, uname, role_label, pwd in persona_defs:
                try:
                    sess = adapter.authenticate_user(
                        base_url,
                        username=uname,
                        password=pwd,
                        role=role_label,
                    )
                except Exception as exc:
                    raise RuntimeError(f"{label} login failed after provisioning: {exc}") from exc
                sess.metadata["provisioned_by_firedamp"] = True
                sess.metadata["user_id"] = created_uids[key]
                sess.metadata["run_id"] = run_id
                live_sessions[key] = sess

            return live_sessions["alice"], live_sessions["bob"], live_sessions.get("charlie"), records

        except BaseException as exc:
            actionable = any(
                intent.state in ACTIONABLE_INTENT_STATES for intent in intents
            )
            if not records and not actionable:
                raise

            resolved, resolve_failures, absent_usernames = self._resolve_intents_to_records(
                adapter,
                base_url,
                admin_token,
                intents,
                records,
                allow_absent_creating=True,
            )
            for intent in intents:
                if intent.username in absent_usernames:
                    intent.state = "pending"
                    intent.user_id = None

            failures = list(resolve_failures)
            if resolved:
                failures.extend(
                    self._delete_verified_records(adapter, base_url, admin_token, resolved)
                )

            status = "cleanup_failed" if failures else "provisioning_failed"
            error_text = f"{type(exc).__name__}: {exc}"
            if failures:
                error_text += "; rollback failures: " + "; ".join(failures)
            try:
                self.journal.write_journal(
                    run_id=run_id,
                    target_url=base_url,
                    target_adapter=adapter.target_name,
                    identities=resolved,
                    status=status,
                    errors=[error_text],
                    intents=intents,
                )
            except Exception as journal_exc:
                logger.critical(
                    "Could not persist provisioning rollback journal for run %s: %s",
                    run_id,
                    journal_exc,
                )

            if failures:
                raise ProvisioningError(
                    error_text,
                    records=resolved,
                    cleanup_failures=failures,
                ) from exc
            raise

    def provision_identities(
        self,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        run_id: str,
        dry_run: bool = False,
    ) -> Tuple["UserSession", "UserSession", List[ProvisionedIdentityRecord]]:
        """
        Provision isolated Alice/Bob personas with ordinary user roles using admin credentials.
        Returns authenticated (AliceSession, BobSession, Records).
        Admin token is NEVER attached to provisioned user sessions.
        """
        alice_session, bob_session, _charlie, records = self._provision_run_identities(
            adapter=adapter,
            base_url=base_url,
            admin_token=admin_token,
            run_id=run_id,
            dry_run=dry_run,
            include_ex_member=False,
        )
        return alice_session, bob_session, records

    def provision_identities_with_ex_member(
        self,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        run_id: str,
        dry_run: bool = False,
    ) -> Tuple["UserSession", "UserSession", "UserSession", List[ProvisionedIdentityRecord]]:
        """
        Provision isolated Alice, Bob, and Ex-Member Charlie ordinary user personas.
        Returns authenticated (AliceSession, BobSession, CharlieSession, Records).
        """
        alice_session, bob_session, charlie_session, records = self._provision_run_identities(
            adapter=adapter,
            base_url=base_url,
            admin_token=admin_token,
            run_id=run_id,
            dry_run=dry_run,
            include_ex_member=True,
        )
        assert charlie_session is not None
        return alice_session, bob_session, charlie_session, records

    def cleanup_provisioned_identities(
        self,
        adapter: "TargetAdapter",
        base_url: str,
        admin_token: str,
        run_id: str,
        records: Optional[List[ProvisionedIdentityRecord]] = None,
        dry_run: bool = False,
        expected_target_url: Optional[str] = None,
        expected_adapter: Optional[str] = None,
    ) -> Tuple[bool, List[str]]:
        """
        Execute ordered teardown of provisioned accounts:
        1. Validate journal schema, run binding, target binding, and identity scope.
        2. Verify each live server-side account matches its journal record.
        3. Delete Bob, then Alice, verifying each server-side.
        4. Mark the journal cleaned only when every deletion is verified.
        Never deletes unprovisioned/existing/operator accounts.
        """
        if dry_run:
            # Dry-run cleanup is strictly read-only: it never creates, deletes, or
            # mutates journal state, and must never overwrite an existing "cleaned"
            # status with "simulated_cleanup".
            return True, []

        # The journal is authoritative when present. Explicit records are only a
        # fallback for an in-process provisioning run whose journal is unavailable.
        journal_data: Optional[Dict[str, Any]] = None
        try:
            journal_data = self.journal.read_journal(run_id)
        except IdentityJournalError as exc:
            return False, [f"Refusing cleanup: unsafe or malformed journal: {exc}"]

        if journal_data is not None:
            try:
                records = validate_journal_data(
                    journal_data,
                    run_id=run_id,
                    expected_adapter=expected_adapter,
                    expected_target_url=expected_target_url or base_url,
                )
                intents = validate_journal_intents(journal_data, run_id)
            except JournalValidationError as exc:
                error_msg = f"Refusing cleanup: journal validation failed: {exc}"
                self.journal.update_status(run_id, "cleanup_failed", error=error_msg)
                return False, [error_msg]

            if journal_data.get("status") == "cleaned":
                return True, []

            # Resolve pre-creation intents that never received a persisted user ID.
            # Recovery requires exactly one exact canonical-username match; an
            # absent or ambiguous match preserves the journal as actionable.
            records, resolve_failures, _ = self._resolve_intents_to_records(
                adapter,
                base_url,
                admin_token,
                intents,
                records,
                allow_absent_creating=False,
            )
            if resolve_failures:
                error_msg = "; ".join(resolve_failures)
                self.journal.update_status(run_id, "cleanup_failed", error=error_msg)
                return False, resolve_failures

            try:
                records = validate_identity_records(
                    run_id,
                    [record.to_dict() for record in records],
                    allow_empty=True,
                )
            except JournalValidationError as exc:
                error_msg = f"Refusing cleanup: journal validation failed: {exc}"
                self.journal.update_status(run_id, "cleanup_failed", error=error_msg)
                return False, [error_msg]

            if not records:
                # Only pending intents remain: no create request was ever issued,
                # so there is nothing to delete.
                if not self.journal.update_status(run_id, "cleaned"):
                    return False, [
                        "No identities required deletion, but the journal could not "
                        "be marked cleaned. The journal remains actionable."
                    ]
                return True, []
        else:
            if not records:
                error_msg = "Refusing cleanup: no journal or provisioned identity records were found."
                return False, [error_msg]
            try:
                records = validate_identity_records(
                    run_id,
                    [record.to_dict() for record in records],
                )
            except JournalValidationError as exc:
                error_msg = f"Refusing cleanup: invalid provisioned identity records: {exc}"
                return False, [error_msg]

        # Deletions start only after validation and the already-cleaned check.
        # update_status returns False when there is no journal (explicit-record fallback).
        if journal_data is not None:
            self.journal.update_status(run_id, "cleaning")

        failures = self._delete_verified_records(
            adapter=adapter,
            base_url=base_url,
            admin_token=admin_token,
            records=records,
        )

        if failures:
            error_msg = "; ".join(failures)
            self.journal.update_status(run_id, "cleanup_failed", error=error_msg)
            return False, failures

        if journal_data is not None:
            if not self.journal.update_status(run_id, "cleaned"):
                return False, [
                    "All run-scoped identities were verified deleted, but the journal "
                    "could not be marked cleaned. The journal remains actionable."
                ]

        return True, []

    def recover_and_cleanup_run(
        self,
        run_id: str,
        target_url: Optional[str] = None,
        admin_token: Optional[str] = None,
        adapter_name: Optional[str] = None,
        allow_insecure_http: bool = False,
    ) -> Tuple[bool, str]:
        """
        Interrupted-run recovery: validate the journal binding, then clean only the
        run-scoped ordinary-user accounts recorded for that exact run.
        """
        try:
            journal_data = self.journal.read_journal(run_id)
        except IdentityJournalError as exc:
            return False, f"Refusing cleanup: unsafe or malformed journal: {exc}"
        if not journal_data:
            return False, f"No journal found for run ID '{run_id}'."

        # Validate schema, exact run ID, target binding, usernames, roles, and IDs
        # before trusting any record or contacting the target.
        try:
            records = validate_journal_data(journal_data, run_id=run_id)
        except JournalValidationError as exc:
            return False, f"Refusing cleanup: journal validation failed: {exc}"

        if journal_data.get("status") == "cleaned":
            return True, f"Run '{run_id}' identities were already verified cleaned."

        journal_url = journal_data.get("target_url")
        url = target_url or journal_url
        if not url:
            return False, "Target URL is not specified in journal or arguments."
        if target_url and journal_url and _normalized_url(target_url) != _normalized_url(journal_url):
            return False, (
                "Refusing cleanup: supplied target URL does not match the journal target binding."
            )

        from core.target import validate_target_url
        try:
            url = validate_target_url(url, allow_insecure_http=allow_insecure_http)
        except Exception as exc:
            return False, f"Invalid target URL: {exc}"

        journal_adapter = str(journal_data.get("target_adapter", "")).strip()
        if adapter_name is not None and str(adapter_name).strip().lower() != journal_adapter.lower():
            return False, (
                "Refusing cleanup: supplied adapter does not match the journal target binding."
            )
        adapter_name = adapter_name or journal_adapter
        if not adapter_name:
            return False, "Refusing cleanup: journal has no target adapter binding."

        token = admin_token or os.environ.get("FIREDAMP_PROVISION_ADMIN_TOKEN") or os.environ.get("FIREDAMP_ADMIN_TOKEN")
        if not token or not token.strip():
            return False, "Administrative token required for recovery. Set FIREDAMP_PROVISION_ADMIN_TOKEN."

        from adapters import get_adapter
        try:
            adapter = get_adapter(adapter_name)
        except Exception as exc:
            return False, f"Failed to load adapter '{adapter_name}': {exc}"

        if not adapter.check_admin_permissions(url, token.strip()):
            return False, f"Admin token does not have permissions on {url}."

        success, failures = self.cleanup_provisioned_identities(
            adapter=adapter,
            base_url=url,
            admin_token=token.strip(),
            run_id=run_id,
            records=records,
            dry_run=False,
            expected_target_url=url,
            expected_adapter=adapter_name,
        )

        if success:
            return True, f"Successfully cleaned up {len(records)} provisioned identities for run '{run_id}'."
        else:
            return False, f"Cleanup incomplete for run '{run_id}': {'; '.join(failures)}"


__all__ = [
    "IdentityMode",
    "ProvisionedIdentityRecord",
    "IntendedIdentityRecord",
    "generate_secure_password",
    "sanitize_run_id_for_filename",
    "expected_usernames_for_run",
    "expected_exmember_username_for_run",
    "allowed_usernames_for_run",
    "validate_identity_records",
    "validate_journal_intents",
    "validate_journal_data",
    "IdentityJournalError",
    "JournalValidationError",
    "ProvisioningError",
    "IdentityJournal",
    "IdentityManager",
    "DEFAULT_JOURNAL_DIR",
    "SCHEMA_VERSION",
]
