"""
Machine-readable Evidence Provenance Manifest & Secret Scrubber (Schema v2.0).

Explicitly distinguishes between five provenance classifications:
1. simulation
2. locally_reproduced_live
3. ci_generated_live
4. operator_reported
5. independently_authenticated

Never claims independent authentication solely because artifacts have SHA-256 checksums.
Never writes passwords, bearer tokens, JWTs, cookies, or raw environment variables.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.engine import sanitize_sensitive_text

SCHEMA_VERSION = "2.0"
IMMUTABLE_IMAGE_REF_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")

EVIDENCE_CLASSIFICATIONS = frozenset({
    "simulation",
    "locally_reproduced_live",
    "ci_generated_live",
    "operator_reported",
    "independently_authenticated",
})

CANARY_TOKEN_RE = re.compile(
    r"^CANARY-FRDP-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}-[0-9a-fA-F]{4}$"
)

_SENSITIVE_KEY_TERMS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "private_key",
    "privkey",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "auth_token",
    "session_token",
    "id_token",
    "bearer_token",
    "session_id",
    "cookie",
    "set_cookie",
    "authorization",
    "webui_secret_key",
    "minio_secret_key",
    "admin_token",
)

_NON_SENSITIVE_EXACT_KEYS = frozenset({
    "token_count",
    "max_tokens",
    "total_tokens",
    "prompt_tokens",
    "completion_tokens",
    "token_verified",
    "canary_token",
    "leaked_canaries",
    "leaked_tokens",
    "sha256",
    "config_hash",
    "firedamp_commit_sha",
})


def _normalize_key(key: str) -> str:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key).strip())
    s = re.sub(r"[-.\s/:]+", "_", s.lower())
    return re.sub(r"_+", "_", s).strip("_")


def is_sensitive_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    norm = _normalize_key(key)
    if not norm or norm in _NON_SENSITIVE_EXACT_KEYS:
        return False
    for term in _SENSITIVE_KEY_TERMS:
        if term in norm:
            return True
    parts = set(norm.split("_"))
    if "token" in parts and not (parts & {"count", "max", "total", "type", "canary", "leaked"}):
        return True
    return False


def scrub_value(value: Any, extra_secrets: Optional[List[str]] = None) -> Any:
    """Recursively scrub credentials, JWTs, cookies, and raw secrets from JSON structures."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            norm_k = _normalize_key(str(k))
            if norm_k == "token_verified" and not isinstance(v, bool):
                out[k] = "[REDACTED]"
            elif is_sensitive_key(str(k)):
                if isinstance(v, str) and CANARY_TOKEN_RE.fullmatch(v.strip()):
                    out[k] = v
                else:
                    out[k] = "[REDACTED]"
            else:
                out[k] = scrub_value(v, extra_secrets=extra_secrets)
        return out
    if isinstance(value, list):
        return [scrub_value(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, str):
        if CANARY_TOKEN_RE.fullmatch(value.strip()):
            return value
        return sanitize_sensitive_text(value, secrets_to_redact=extra_secrets)
    return value


def compute_config_hash(config_payload: Dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash over canonicalized configuration metadata."""
    canonical = json.dumps(scrub_value(config_payload), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def write_restricted_file(path: Path, content: str) -> None:
    """Write text atomically/safely with 0600 permissions, refusing symlinks."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink output path: {path}")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(str(path), 0o600)


def build_provenance_manifest(
    *,
    run_id: str,
    evidence_classification: str,
    firedamp_commit_sha: str,
    cve_id: str,
    probe_id: str,
    target_product: str,
    target_version: str,
    immutable_image_digest: str,
    config_hash: str,
    backend_type: str,
    preconditions: List[str],
    docker_version: str,
    started_at: str,
    completed_at: str,
    expected_result: str,
    observed_result: str,
    canary_verification: Dict[str, Any],
    baseline_verification: Dict[str, Any],
    cleanup_verification: Dict[str, Any],
    sanitized_artifacts: Dict[str, Dict[str, Any]],
    dependency_images: Optional[Dict[str, str]] = None,
    extra_secrets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Construct a schema-v2.0 evidence manifest with explicit provenance tier."""
    if evidence_classification not in EVIDENCE_CLASSIFICATIONS:
        raise ValueError(
            f"Invalid evidence_classification {evidence_classification!r}; "
            f"must be one of {sorted(EVIDENCE_CLASSIFICATIONS)}"
        )

    is_indep_auth = evidence_classification == "independently_authenticated"
    is_live = evidence_classification != "simulation"

    checksum_map = {
        name: info["sha256"]
        for name, info in sorted(sanitized_artifacts.items())
        if isinstance(info, dict) and "sha256" in info
    }

    manifest: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "evidence_classification": evidence_classification,
        "live_execution": is_live,
        "cryptographic_origin_authenticated": is_indep_auth,
        "provenance_notes": (
            "SHA-256 checksums bind sanitized artifacts to this manifest for integrity "
            "verification, but checksums alone do not constitute independent external "
            "origin authentication."
        ),
        "firedamp_commit_sha": firedamp_commit_sha,
        "cve_id": cve_id,
        "probe_id": probe_id,
        "target_product": target_product,
        "target_version": target_version,
        "immutable_image_digest": immutable_image_digest,
        "dependency_images": dependency_images or {},
        "config_hash": config_hash,
        "backend_type": backend_type,
        "preconditions": list(preconditions),
        "python_version": sys.version.split()[0],
        "docker_version": docker_version,
        "started_at": started_at,
        "completed_at": completed_at,
        "expected_result": expected_result,
        "observed_result": observed_result,
        "canary_verification": canary_verification,
        "baseline_verification": baseline_verification,
        "cleanup_verification": cleanup_verification,
        "sanitized_artifacts": sanitized_artifacts,
        "sha256_checksums": checksum_map,
    }
    return scrub_value(manifest, extra_secrets=extra_secrets)


def validate_manifest_schema(manifest: Dict[str, Any]) -> List[str]:
    """Validate required fields and provenance invariants on a manifest dictionary."""
    errors: List[str] = []
    required_fields = (
        "schema_version",
        "run_id",
        "evidence_classification",
        "live_execution",
        "cryptographic_origin_authenticated",
        "firedamp_commit_sha",
        "cve_id",
        "probe_id",
        "target_product",
        "target_version",
        "immutable_image_digest",
        "config_hash",
        "backend_type",
        "preconditions",
        "python_version",
        "docker_version",
        "started_at",
        "completed_at",
        "expected_result",
        "observed_result",
        "canary_verification",
        "baseline_verification",
        "cleanup_verification",
        "sanitized_artifacts",
        "sha256_checksums",
    )
    for field_name in required_fields:
        if field_name not in manifest:
            errors.append(f"Missing required manifest field: {field_name}")

    cls_val = manifest.get("evidence_classification")
    if cls_val not in EVIDENCE_CLASSIFICATIONS:
        errors.append(f"Invalid evidence_classification: {cls_val!r}")
    elif cls_val != "independently_authenticated" and manifest.get("cryptographic_origin_authenticated") is True:
        errors.append(
            "Manifest claims cryptographic_origin_authenticated=True without independently_authenticated classification"
        )
    if cls_val == "simulation" and manifest.get("live_execution") is True:
        errors.append("Simulation manifest must not set live_execution=True")

    if manifest.get("live_execution") is True:
        img_ref = manifest.get("immutable_image_digest")
        if not isinstance(img_ref, str) or not IMMUTABLE_IMAGE_REF_RE.fullmatch(img_ref):
            errors.append(
                f"Live manifest requires immutable '@sha256:' target image reference, got {img_ref!r}"
            )
        dep_imgs = manifest.get("dependency_images")
        if dep_imgs is not None:
            if not isinstance(dep_imgs, dict):
                errors.append("'dependency_images' must be a dictionary when provided")
            else:
                for dep_name, dep_ref in dep_imgs.items():
                    if not isinstance(dep_ref, str) or not IMMUTABLE_IMAGE_REF_RE.fullmatch(dep_ref):
                        errors.append(
                            f"Live dependency '{dep_name}' requires immutable '@sha256:' reference, got {dep_ref!r}"
                        )

    return errors


def write_evidence_bundle(
    output_dir: Path,
    artifacts: Dict[str, Any],
    manifest_kwargs: Dict[str, Any],
    extra_secrets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Scrub, write, checksum, and verify a complete sanitized evidence bundle."""
    if output_dir.is_symlink():
        raise ValueError(f"Refusing symlink output_dir: {output_dir}")
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(str(output_dir), 0o700)

    sanitized_artifacts_meta: Dict[str, Dict[str, Any]] = {}
    checksum_lines: List[str] = []

    for filename, payload in sorted(artifacts.items()):
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValueError(f"Invalid artifact filename: {filename!r}")
        if isinstance(payload, (dict, list)):
            scrubbed = scrub_value(payload, extra_secrets=extra_secrets)
            rendered = json.dumps(scrubbed, indent=2) + "\n"
        else:
            rendered = sanitize_sensitive_text(str(payload), secrets_to_redact=extra_secrets)
            if not rendered.endswith("\n"):
                rendered += "\n"

        dest = output_dir / filename
        write_restricted_file(dest, rendered)
        digest = sha256_file(dest)
        sanitized_artifacts_meta[filename] = {
            "sha256": digest,
            "size_bytes": dest.stat().st_size,
        }
        checksum_lines.append(f"{digest}  {filename}")

    manifest = build_provenance_manifest(
        sanitized_artifacts=sanitized_artifacts_meta,
        extra_secrets=extra_secrets,
        **manifest_kwargs,
    )
    manifest_text = json.dumps(manifest, indent=2) + "\n"
    manifest_path = output_dir / "manifest.json"
    write_restricted_file(manifest_path, manifest_text)
    manifest_sha = sha256_file(manifest_path)
    checksum_lines.append(f"{manifest_sha}  manifest.json")

    write_restricted_file(output_dir / "SHA256SUMS.txt", "\n".join(checksum_lines) + "\n")
    return manifest


def write_telemetry_bundle(
    telemetry_dir: Path,
    filename: str,
    payload: Dict[str, Any],
    *,
    cve_id: str,
    evidence_classification: str,
    extra_secrets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Scrub, write, and SHA-256 protect supplemental telemetry bytes after target evidence.

    Computes the SHA-256 checksum over the exact written bytes of ``filename`` and
    stores it in deterministic accompanying ``telemetry-manifest.json`` and ``SHA256SUMS.txt``
    with 0o600 permissions, explicitly setting ``cryptographic_origin_authenticated=False``.
    """
    if not _is_safe_simple_filename(filename):
        raise ValueError(f"Invalid telemetry filename: {filename!r}")
    for ancestor in (telemetry_dir.parent, telemetry_dir):
        if ancestor.is_symlink():
            raise ValueError(f"Refusing symlink telemetry path: {ancestor}")
    if evidence_classification not in EVIDENCE_CLASSIFICATIONS:
        raise ValueError(
            f"Invalid evidence_classification {evidence_classification!r}; "
            f"must be one of {sorted(EVIDENCE_CLASSIFICATIONS)}"
        )

    telemetry_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(str(telemetry_dir), 0o700)

    scrubbed = scrub_value(payload, extra_secrets=extra_secrets)
    rendered = json.dumps(scrubbed, indent=2, sort_keys=True) + "\n"
    data_path = telemetry_dir / filename
    write_restricted_file(data_path, rendered)

    raw_bytes = data_path.read_bytes()
    data_sha = sha256_bytes(raw_bytes)
    data_size = len(raw_bytes)

    telemetry_manifest: Dict[str, Any] = {
        "schema_version": "1.0",
        "artifact_type": "between_target_telemetry",
        "cve_id": cve_id,
        "evidence_classification": evidence_classification,
        "cryptographic_origin_authenticated": False,
        "provenance_notes": (
            "SHA-256 checksums protect sanitized telemetry bytes against accidental "
            "corruption or post-hoc edits, and do not constitute cryptographic origin "
            "authentication."
        ),
        "telemetry_artifacts": {
            filename: {
                "sha256": data_sha,
                "size_bytes": data_size,
            }
        },
        "sha256_checksums": {
            filename: data_sha,
        },
    }
    manifest_text = json.dumps(scrub_value(telemetry_manifest, extra_secrets=extra_secrets), indent=2, sort_keys=True) + "\n"
    manifest_path = telemetry_dir / "telemetry-manifest.json"
    write_restricted_file(manifest_path, manifest_text)
    manifest_sha = sha256_bytes(manifest_path.read_bytes())

    checksum_lines = [
        f"{data_sha}  {filename}",
        f"{manifest_sha}  telemetry-manifest.json",
    ]
    write_restricted_file(telemetry_dir / "SHA256SUMS.txt", "\n".join(checksum_lines) + "\n")
    return telemetry_manifest


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _is_safe_simple_filename(name: Any) -> bool:
    if not isinstance(name, str) or not name or name != name.strip():
        return False
    if name in (".", ".."):
        return False
    return "/" not in name and "\\" not in name and ".." not in name and "\x00" not in name


def _no_duplicate_object_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _loads_json_no_duplicate_keys(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_no_duplicate_object_pairs)


def _open_verified_directory(target_dir: Path, evidence_root: Optional[Path] = None) -> int:
    """Open `target_dir` with O_DIRECTORY|O_NOFOLLOW, rejecting symlinked components from `evidence_root`.

    Uses dir_fd stepping from `evidence_root` when provided to mitigate path-component TOCTOU races;
    still assumes `evidence_root` itself lives on a trusted parent mount.
    """
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if evidence_root is not None:
        try:
            rel_parts = target_dir.relative_to(evidence_root).parts
        except ValueError as exc:
            raise ValueError(f"Directory {target_dir} escapes evidence root {evidence_root}") from exc
        try:
            st_root = os.lstat(str(evidence_root))
        except OSError as exc:
            raise ValueError(f"Missing or inaccessible evidence root {evidence_root}: {exc}") from exc
        if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
            raise ValueError(f"Evidence root invalid or symlinked: {evidence_root}")
        cur_fd = os.open(str(evidence_root), dir_flags)
        try:
            for part in rel_parts:
                st_part = os.lstat(part, dir_fd=cur_fd)
                if stat.S_ISLNK(st_part.st_mode) or not stat.S_ISDIR(st_part.st_mode):
                    raise ValueError(f"Refusing symlink or non-directory path component: {part!r}")
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
            return cur_fd
        except Exception:
            os.close(cur_fd)
            raise

    if target_dir.parent != target_dir:
        try:
            st_parent = os.lstat(str(target_dir.parent))
            if stat.S_ISLNK(st_parent.st_mode):
                raise ValueError(f"Refusing symlink parent directory: {target_dir.parent}")
        except OSError as exc:
            raise ValueError(f"Telemetry parent inaccessible: {exc}") from exc

    try:
        st_dir = os.lstat(str(target_dir))
    except OSError as exc:
        raise ValueError(f"Telemetry directory invalid or missing {target_dir}: {exc}") from exc
    if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
        raise ValueError(f"Telemetry directory invalid or symlinked: {target_dir}")
    return os.open(str(target_dir), dir_flags)


def _read_regular_nofollow_bytes(dir_fd: int, filename: str, *, require_restricted: bool = True) -> Tuple[Optional[bytes], List[str]]:
    """Open a regular non-symlink file relative to `dir_fd`, verify mode, and read exact bytes."""
    errs: List[str] = []
    if not _is_safe_simple_filename(filename):
        return None, [f"Unsafe filename rejected: {filename!r}"]
    try:
        st_link = os.lstat(filename, dir_fd=dir_fd)
    except OSError:
        return None, [f"Missing required file: {filename}"]
    if stat.S_ISLNK(st_link.st_mode):
        return None, [f"Refusing symlink file: {filename}"]
    if not stat.S_ISREG(st_link.st_mode):
        return None, [f"Refusing non-regular file: {filename}"]

    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, file_flags, dir_fd=dir_fd)
    except OSError as exc:
        return None, [f"Refusing or unable to open {filename}: {exc}"]
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            return None, [f"Refusing non-regular file descriptor: {filename}"]
        if require_restricted and (stat.S_IMODE(st_fd.st_mode) & 0o077) != 0:
            errs.append(f"Telemetry file permissions too permissive (expected 0600): {filename}")
        chunks: List[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks), errs
    finally:
        os.close(fd)


def verify_telemetry_bundle(
    telemetry_dir: Path,
    required_filename: str = "between-targets.json",
    *,
    evidence_root: Optional[Path] = None,
) -> List[str]:
    """Verify exact-byte SHA-256 integrity, permissions, filenames, and manifest claims for telemetry."""
    if not _is_safe_simple_filename(required_filename):
        return [f"Unsafe required telemetry filename: {required_filename!r}"]

    try:
        dir_fd = _open_verified_directory(telemetry_dir, evidence_root=evidence_root)
    except (OSError, ValueError) as exc:
        return [str(exc)]

    errors: List[str] = []
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode):
            return [f"Telemetry path is not a directory: {telemetry_dir}"]
        if (stat.S_IMODE(dir_st.st_mode) & 0o077) != 0:
            errors.append(f"Telemetry directory permissions too permissive: {telemetry_dir}")

        expected_files = {required_filename, "telemetry-manifest.json", "SHA256SUMS.txt"}
        actual_entries = set(os.listdir(dir_fd))
        for missing in sorted(expected_files - actual_entries):
            errors.append(f"Missing required telemetry file: {telemetry_dir / missing}")
        for unexpected in sorted(actual_entries - expected_files):
            errors.append(f"Unexpected entry in telemetry directory: {unexpected!r}")

        data_bytes, data_errs = _read_regular_nofollow_bytes(dir_fd, required_filename)
        manifest_bytes, man_errs = _read_regular_nofollow_bytes(dir_fd, "telemetry-manifest.json")
        sums_bytes, sums_errs = _read_regular_nofollow_bytes(dir_fd, "SHA256SUMS.txt")
        errors.extend(data_errs)
        errors.extend(man_errs)
        errors.extend(sums_errs)
    finally:
        os.close(dir_fd)

    if data_bytes is None or manifest_bytes is None or sums_bytes is None:
        return errors

    try:
        manifest = _loads_json_no_duplicate_keys(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return errors + [f"Invalid telemetry-manifest.json: {exc}"]

    if not isinstance(manifest, dict):
        return errors + ["telemetry-manifest.json must contain a JSON object"]

    if required_filename.endswith(".json"):
        try:
            payload_obj = _loads_json_no_duplicate_keys(data_bytes.decode("utf-8"))
            if not isinstance(payload_obj, dict):
                errors.append(f"{required_filename} must contain a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"Invalid {required_filename}: {exc}")

    if manifest.get("schema_version") != "1.0":
        errors.append(f"Unexpected telemetry manifest schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("artifact_type") != "between_target_telemetry":
        errors.append(f"Unexpected telemetry manifest artifact_type: {manifest.get('artifact_type')!r}")
    if not isinstance(manifest.get("cve_id"), str) or not str(manifest.get("cve_id")).strip():
        errors.append("Telemetry manifest missing valid cve_id")
    if manifest.get("evidence_classification") not in EVIDENCE_CLASSIFICATIONS:
        errors.append(
            f"Telemetry manifest invalid evidence_classification: {manifest.get('evidence_classification')!r}"
        )
    if manifest.get("cryptographic_origin_authenticated") is not False:
        errors.append("Telemetry manifest must set cryptographic_origin_authenticated=False")

    actual_sha = sha256_bytes(data_bytes)
    actual_size = len(data_bytes)

    artifacts = manifest.get("telemetry_artifacts")
    if not isinstance(artifacts, dict):
        errors.append("telemetry-manifest.json missing telemetry_artifacts mapping")
    else:
        for art_key in artifacts.keys():
            if not _is_safe_simple_filename(art_key):
                errors.append(f"Unsafe artifact filename in telemetry_artifacts: {art_key!r}")
        if set(artifacts.keys()) != {required_filename}:
            errors.append(
                f"telemetry_artifacts keys {sorted(artifacts.keys())!r} do not match expected {[required_filename]!r}"
            )
        art_entry = artifacts.get(required_filename)
        if not isinstance(art_entry, dict):
            errors.append(f"telemetry-manifest.json invalid telemetry_artifacts[{required_filename!r}]")
        else:
            art_sha = art_entry.get("sha256")
            if not isinstance(art_sha, str) or not _HEX64_RE.fullmatch(art_sha) or art_sha != actual_sha:
                errors.append(f"Exact byte SHA-256 mismatch in telemetry_artifacts for {required_filename}")
            art_size = art_entry.get("size_bytes")
            if type(art_size) is not int or art_size != actual_size:
                errors.append(f"Exact byte size mismatch in telemetry_artifacts for {required_filename}")

    checksums = manifest.get("sha256_checksums")
    if not isinstance(checksums, dict):
        errors.append("telemetry-manifest.json missing sha256_checksums mapping")
    else:
        for c_key in checksums.keys():
            if not _is_safe_simple_filename(c_key):
                errors.append(f"Unsafe checksum filename in sha256_checksums: {c_key!r}")
        if set(checksums.keys()) != {required_filename}:
            errors.append(
                f"sha256_checksums keys {sorted(checksums.keys())!r} do not match expected {[required_filename]!r}"
            )
        man_sha = checksums.get(required_filename)
        if not isinstance(man_sha, str) or not _HEX64_RE.fullmatch(man_sha) or man_sha != actual_sha:
            errors.append(f"Exact byte SHA-256 mismatch in sha256_checksums for {required_filename}")

    actual_manifest_sha = sha256_bytes(manifest_bytes)
    try:
        sums_text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return errors + [f"Invalid UTF-8 in telemetry SHA256SUMS.txt: {exc}"]

    sums_map: Dict[str, str] = {}
    for line in sums_text.splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not _HEX64_RE.fullmatch(parts[0]) or not _is_safe_simple_filename(parts[1]):
            errors.append(f"Malformed SHA256SUMS.txt line in telemetry dir: {line!r}")
            continue
        fname = parts[1]
        if fname in sums_map:
            errors.append(f"Duplicate filename in telemetry SHA256SUMS.txt: {fname!r}")
            continue
        sums_map[fname] = parts[0]

    expected_sums_keys = {required_filename, "telemetry-manifest.json"}
    if set(sums_map.keys()) != expected_sums_keys:
        errors.append(
            f"SHA256SUMS.txt entries {sorted(sums_map.keys())!r} do not match expected {sorted(expected_sums_keys)!r}"
        )
    if sums_map.get(required_filename) != actual_sha:
        errors.append(f"SHA256SUMS.txt byte digest mismatch for {required_filename}")
    if sums_map.get("telemetry-manifest.json") != actual_manifest_sha:
        errors.append("SHA256SUMS.txt byte digest mismatch for telemetry-manifest.json")

    return errors


def verify_ci_evidence_tree(
    root: Path,
    lab_outcome: str,
    expected_classification: str = "ci_generated_live",
) -> Tuple[bool, str]:
    """Verify manifests, checksums, and telemetry bundles across a CI evidence directory."""
    if root.is_symlink():
        return False, f"Refusing symlink evidence root: {root}"
    if not root.exists():
        if lab_outcome == "success":
            return False, f"No evidence directory produced at {root}"
        return True, f"Skipping manifest check: lab step did not produce artifacts (outcome={lab_outcome})."

    symlinks = sorted(str(p) for p in root.rglob("*") if p.is_symlink())
    if symlinks:
        return False, f"Refusing symlink(s) inside evidence directory: {symlinks}"

    manifests = sorted(root.rglob("manifest.json"))
    telemetry_dirs = sorted(
        {p for p in root.rglob("*") if p.name == "telemetry"}
        | {p.parent for p in root.rglob("between-targets.json")}
        | {p.parent for p in root.rglob("telemetry-manifest.json")}
    )

    if not manifests and not telemetry_dirs:
        if lab_outcome == "success":
            return False, "No manifest.json files found in evidence directory"
        return True, "Skipping manifest check: no manifest.json or telemetry files written before lab failure."

    errors: List[str] = []
    if lab_outcome == "success" and not manifests:
        errors.append("No manifest.json files found in evidence directory despite lab step success")

    for mpath in manifests:
        try:
            dir_fd = _open_verified_directory(mpath.parent, evidence_root=root)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            continue
        try:
            m_bytes, m_errs = _read_regular_nofollow_bytes(dir_fd, "manifest.json", require_restricted=False)
            if m_errs or m_bytes is None:
                errors.extend(f"{mpath}: {e}" for e in m_errs)
                continue
            try:
                data = _loads_json_no_duplicate_keys(m_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                errors.append(f"Invalid manifest {mpath}: {exc}")
                continue
            errs = validate_manifest_schema(data)
            if errs:
                errors.append(f"Invalid manifest {mpath}: {errs}")
                continue
            if data.get("evidence_classification") != expected_classification:
                errors.append(
                    f"Unexpected classification in {mpath}: {data.get('evidence_classification')}"
                )
            checksums_map = data.get("sha256_checksums")
            if not isinstance(checksums_map, dict):
                errors.append(f"Invalid manifest {mpath}: sha256_checksums must be a mapping")
                continue
            for fname, expected_sha in checksums_map.items():
                art_bytes, art_errs = _read_regular_nofollow_bytes(dir_fd, fname, require_restricted=False)
                if art_errs or art_bytes is None:
                    errors.append(f"Artifact verification error for {mpath.parent / fname}: {art_errs}")
                elif sha256_bytes(art_bytes) != expected_sha:
                    errors.append(f"Checksum mismatch for {mpath.parent / fname}")

            sums_bytes, sums_errs = _read_regular_nofollow_bytes(dir_fd, "SHA256SUMS.txt", require_restricted=False)
            if sums_errs or sums_bytes is None:
                errors.append(f"SHA256SUMS.txt verification error in {mpath.parent}: {sums_errs}")
            else:
                try:
                    sums_text = sums_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    errors.append(f"Invalid UTF-8 in {mpath.parent / 'SHA256SUMS.txt'}: {exc}")
                    sums_text = ""
                sums_map: Dict[str, str] = {}
                for line in sums_text.splitlines():
                    if not line.strip():
                        continue
                    parts = line.split("  ", 1)
                    if len(parts) != 2 or not _HEX64_RE.fullmatch(parts[0]) or not _is_safe_simple_filename(parts[1]):
                        errors.append(f"Malformed SHA256SUMS.txt line in {mpath.parent}: {line!r}")
                        continue
                    if parts[1] in sums_map:
                        errors.append(f"Duplicate filename in {mpath.parent / 'SHA256SUMS.txt'}: {parts[1]!r}")
                        continue
                    sums_map[parts[1]] = parts[0]
                expected_sums_keys = set(checksums_map.keys()) | {"manifest.json"}
                if set(sums_map.keys()) != expected_sums_keys:
                    errors.append(
                        f"SHA256SUMS.txt entries in {mpath.parent} {sorted(sums_map.keys())!r} "
                        f"do not match expected {sorted(expected_sums_keys)!r}"
                    )
                else:
                    if sha256_bytes(m_bytes) != sums_map.get("manifest.json"):
                        errors.append(f"SHA256SUMS.txt byte digest mismatch for {mpath}")
                    for fname, expected_sha in checksums_map.items():
                        if sums_map.get(fname) != expected_sha:
                            errors.append(f"SHA256SUMS.txt byte digest mismatch for {mpath.parent / fname}")
        finally:
            os.close(dir_fd)

        # Every CVE whose vulnerable bundle completed must have a telemetry bundle unless
        # fixed already completed with the exact same immutable image digest.
        if mpath.parent.name == "vulnerable":
            cve_dir = mpath.parent.parent
            tel_dir = cve_dir / "telemetry"
            if tel_dir not in telemetry_dirs and not tel_dir.exists() and not tel_dir.is_symlink():
                same_fixed_digest = False
                fixed_manifest = cve_dir / "fixed" / "manifest.json"
                if fixed_manifest.is_file() and not fixed_manifest.is_symlink():
                    try:
                        vuln_obj = json.loads(mpath.read_text(encoding="utf-8"))
                        fixed_obj = json.loads(fixed_manifest.read_text(encoding="utf-8"))
                        v_img = vuln_obj.get("immutable_image_digest")
                        f_img = fixed_obj.get("immutable_image_digest")
                        same_fixed_digest = isinstance(v_img, str) and bool(v_img) and v_img == f_img
                    except (OSError, json.JSONDecodeError):
                        same_fixed_digest = False
                if not same_fixed_digest:
                    errors.append(
                        f"Incomplete evidence for {cve_dir.name}: vulnerable manifest exists without required telemetry bundle"
                    )

    for tdir in telemetry_dirs:
        t_errs = verify_telemetry_bundle(tdir, evidence_root=root)
        errors.extend(f"{tdir}: {e}" for e in t_errs)

    if errors:
        return False, "; ".join(errors)

    return True, f"Verified {len(manifests)} sanitized manifest(s) and {len(telemetry_dirs)} telemetry bundle(s)."
