"""Firedamp release management, synchronization, and fail-closed publication gates."""

from __future__ import annotations

import argparse
import dataclasses
import email.parser
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

LEGACY_UNPREFIXED_TAGS = frozenset({"0.2.0", "0.2.1"})
HISTORICAL_TAGS = ("v0.1.0", "0.2.0", "0.2.1")
REQUIRED_LIVE_CVES = (
    "CVE-2026-28788",
    "CVE-2026-44560",
    "CVE-2026-45398",
    "CVE-2026-54019",
)
ALLOWED_VALIDATION_REPOS = frozenset({"pr60t/firedamp-validation"})
REQUIRED_CI_CHECKS = (
    "Test & Package (Python 3.10)",
    "Test & Package (Python 3.11)",
    "Test & Package (Python 3.12)",
    "CLI Dry-Run Simulation Smoke Check",
)
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
CORE_VERSION_LINE_RE = re.compile(
    r'^(?P<prefix>__version__\s*=\s*["\'])(?P<version>\d+\.\d+\.\d+)(?P<suffix>["\'](?:\s*#\s*x-release-please-version)?)\s*$',
    re.MULTILINE,
)
INSTALL_REF_LINE_RE = re.compile(
    r'^(DEFAULT_FIREDAMP_REF=")(v?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))(")\s*$',
    re.MULTILINE,
)
CONVENTIONAL_HEADER_RE = re.compile(
    r"^(?P<type>[a-z]+)(?:\((?P<scope>[^)]+)\))?(?P<bang>!)?:\s+(?P<description>.+)$"
)
RELEASE_AS_RE = re.compile(r"(?im)^Release-As:\s*(\d+\.\d+\.\d+)\s*$")
BREAKING_FOOTER_RE = re.compile(r"(?m)^BREAKING[ -]CHANGE:\s+")

# Release-triggering vs non-releasing commit types aligned with release-please-config.json
MINOR_BUMP_TYPES = frozenset({"feat"})
PATCH_BUMP_TYPES = frozenset({"fix"})
NON_RELEASING_TYPES = frozenset(
    {"docs", "test", "ci", "chore", "refactor", "style", "build", "perf", "revert"}
)

SECURITY_PREFIXES = (
    "adapters/",
    "core/",
    "probes/",
    "policies/",
    "tests/integration/openwebui_cve_lab/",
    ".github/actions/firedamp-scan/",
)
SECURITY_ROOT_FILES = ("cli.py", "requirements.txt", "pyproject.toml", "install.sh")
REUSE_SAFE_EXACT_FILES = frozenset(
    {
        "README.md",
        "CHANGELOG.md",
        "CVE_AUDIT.md",
        "probes/cves/CVE_CATALOG.md",
        ".release-please-manifest.json",
    }
)
REUSE_SAFE_PREFIXES = ("docs/", "wiki/")
REUSE_SAFE_ONLY_VERSION_FILES = frozenset({"core/__init__.py", "install.sh"})

FORBIDDEN_ARCHIVE_PATTERNS = (
    re.compile(r"(^|/)\.git(/|$)"),
    re.compile(r"(^|/)\.firedamp-agent(/|$)"),
    re.compile(r"(^|/)\.venv(/|$)"),
    re.compile(r"(^|/)graphify-out(/|$)"),
    re.compile(r"(^|/)\.env(?:\.(?!example$)[^/]+)?$", re.IGNORECASE),
    re.compile(r"(^|/)scratch(/|$)"),
    re.compile(r"(^|/)evidence(/|$)"),
    re.compile(r"\.(pem|key|p12|pfx)$", re.IGNORECASE),
)

RAW_INSTALL_URL_RE = re.compile(
    r"(https://raw\.githubusercontent\.com/pr60t/firedamp/)([^/\s]+)(/install\.sh)"
)


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a strict MAJOR.MINOR.PATCH string into an integer tuple."""
    match = SEMVER_RE.fullmatch(version.strip())
    if not match:
        raise ValueError(f"Invalid semantic version: {version!r}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def resolve_expected_tag(version: str) -> str:
    """Return the Git tag name for a Firedamp version.

    Historical 0.2.0 and 0.2.1 tags are preserved without a ``v`` prefix; all
    subsequent releases use ``vMAJOR.MINOR.PATCH``.
    """
    parse_semver(version)
    if version in LEGACY_UNPREFIXED_TAGS:
        return version
    return f"v{version}"


def normalize_tag_to_version(tag: str) -> str:
    """Convert a historical or future release tag to its canonical SemVer string."""
    cleaned = tag.strip()
    if not cleaned or cleaned == "main":
        raise ValueError(f"Tag {tag!r} is not a pinned release version")
    candidate = cleaned[1:] if cleaned.startswith("v") else cleaned
    parse_semver(candidate)
    if cleaned in LEGACY_UNPREFIXED_TAGS:
        return cleaned
    if cleaned.startswith("v"):
        return candidate
    raise ValueError(
        f"Unprefixed tag {tag!r} is only valid for legacy releases {sorted(LEGACY_UNPREFIXED_TAGS)}"
    )


def calculate_next_version(current_version: str, commit_messages: Sequence[str]) -> str | None:
    """Calculate the next semantic version under Firedamp's pre-1.0 and >=1.0 policy.

    Policy:
    - ``fix:`` -> patch bump
    - ``feat:`` -> minor bump
    - Breaking change (`!` or `BREAKING CHANGE:`) -> minor bump when major == 0,
      major bump when major >= 1
    - Docs, tests, CI, chore, refactor, style, build -> no release by default
    - Explicit ``Release-As: X.Y.Z`` footer overrides computed bump if valid.
    """
    major, minor, patch = parse_semver(current_version)
    bump_level = 0  # 0=none, 1=patch, 2=minor, 3=major

    for msg in commit_messages:
        override = RELEASE_AS_RE.search(msg)
        if override:
            target = override.group(1)
            parse_semver(target)
            return target

        lines = [line.rstrip() for line in msg.splitlines() if line.strip()]
        if not lines:
            continue
        header_match = CONVENTIONAL_HEADER_RE.match(lines[0])
        if not header_match:
            continue

        ctype = header_match.group("type")
        is_breaking = bool(header_match.group("bang")) or bool(BREAKING_FOOTER_RE.search(msg))

        if is_breaking:
            bump_level = max(bump_level, 2 if major == 0 else 3)
        elif ctype in MINOR_BUMP_TYPES:
            bump_level = max(bump_level, 2)
        elif ctype in PATCH_BUMP_TYPES:
            bump_level = max(bump_level, 1)
        elif ctype in NON_RELEASING_TYPES:
            continue

    if bump_level == 0:
        return None
    if bump_level == 3:
        return f"{major + 1}.0.0"
    if bump_level == 2:
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def read_canonical_version(repo_root: Path) -> str:
    """Read authoritative ``core.__version__`` without importing stale packages."""
    core_init = repo_root / "core" / "__init__.py"
    text = core_init.read_text(encoding="utf-8")
    match = CORE_VERSION_LINE_RE.search(text)
    if not match:
        raise ValueError(f"Could not find __version__ assignment in {core_init}")
    version = match.group("version")
    parse_semver(version)
    return version


def _replace_required(pattern: re.Pattern[str] | str, repl: Any, text: str, label: str, *, flags: int = 0) -> str:
    compiled = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
    updated, count = compiled.subn(repl, text)
    if count == 0:
        raise ValueError(f"Expected pattern for {label} not found")
    return updated


def _sync_doc_text(path: Path, version: str, tag: str) -> str:
    text = path.read_text(encoding="utf-8")
    name = path.name
    updated = RAW_INSTALL_URL_RE.sub(rf"\g<1>{tag}\g<3>", text)

    if name == "README.md":
        updated = _replace_required(
            RAW_INSTALL_URL_RE, rf"\g<1>{tag}\g<3>", text, "README.md raw install URL"
        )
        updated = _replace_required(
            r"(>\s*\*\*Release & Installer Tag Alignment \()([^)]+)(\):\*\*)",
            rf"\g<1>`{version}`\g<3>",
            updated,
            "README.md alignment header",
        )
        updated = _replace_required(
            r'(DEFAULT_FIREDAMP_REF=")([^"]+)(")',
            rf"\g<1>{tag}\g<3>",
            updated,
            "README.md DEFAULT_FIREDAMP_REF",
        )
        updated = _replace_required(
            r"(use the authoritative `)([^`]+)(` release version)",
            rf"\g<1>{version}\g<3>",
            updated,
            "README.md authoritative version",
        )
        updated = _replace_required(
            r"(\*\*release-pinned `install\.sh`\*\* clones `)([^`]+)(` by default)",
            rf"\g<1>{tag}\g<3>",
            updated,
            "README.md pinned clone tag",
        )
        updated = _replace_required(
            r"(\(The installer defaults to ref `)([^`]+)(`)",
            rf"\g<1>{tag}\g<3>",
            updated,
            "README.md installer default ref",
        )
    elif name == "Home.md":
        updated = _replace_required(
            RAW_INSTALL_URL_RE, rf"\g<1>{tag}\g<3>", text, "wiki/Home.md raw install URL"
        )
        updated = _replace_required(
            r"(execute the release-pinned Linux installer \()(`[^`]+`)(\))",
            rf"\g<1>`{tag}`\g<3>",
            updated,
            "wiki/Home.md quick install tag",
        )
    elif name == "Quickstart.md":
        updated = _replace_required(
            RAW_INSTALL_URL_RE, rf"\g<1>{tag}\g<3>", text, "wiki/Quickstart.md raw install URL"
        )
        updated = _replace_required(
            r'(`install\.sh` \(`DEFAULT_FIREDAMP_REF=")([^"]+)("`\) are aligned on `)([^`]+)(`)',
            rf"\g<1>{tag}\g<3>{version}\g<5>",
            updated,
            "wiki/Quickstart.md version note",
        )
        updated = _replace_required(
            r"(#### Option B: Release-Pinned Linux Installer Script \()(`[^`]+`)(\))",
            rf"\g<1>`{tag}`\g<3>",
            updated,
            "wiki/Quickstart.md Option B heading",
        )
        updated = _replace_required(
            r"(Download the )(`[^`]+`)( installer to a temporary file)",
            rf"\g<1>`{tag}`\g<3>",
            updated,
            "wiki/Quickstart.md Option B download text",
        )
    elif name == "_Sidebar.md":
        updated = _replace_required(
            r"^\*\*Firedamp v\d+\.\d+\.\d+\*\*$",
            f"**Firedamp v{version}**",
            updated,
            "wiki/_Sidebar.md version header",
            flags=re.MULTILINE,
        )
    elif name == "CVE_CATALOG.md":
        updated = _replace_required(
            r"^\*\*Forensic Audit Edition \(Firedamp `[^`]+`\)\*\*$",
            f"**Forensic Audit Edition (Firedamp `{version}`)**",
            updated,
            "probes/cves/CVE_CATALOG.md edition header",
            flags=re.MULTILINE,
        )
    return updated


def sync_release_references(repo_root: Path, *, dry_run: bool = False) -> list[Path]:
    """Synchronize all version and tag references from canonical ``core/__init__.py``.

    Returns the list of files updated (or needing update in ``dry_run`` mode).
    """
    version = read_canonical_version(repo_root)
    tag = resolve_expected_tag(version)
    changed_files: list[Path] = []

    def _apply(path: Path, new_content: str) -> None:
        old_content = path.read_text(encoding="utf-8") if path.exists() else ""
        if new_content != old_content:
            changed_files.append(path)
            if not dry_run:
                path.write_text(new_content, encoding="utf-8")

    # 1. Manifest
    manifest_path = repo_root / ".release-please-manifest.json"
    _apply(manifest_path, json.dumps({".": version}, indent=2) + "\n")

    # 2. Installer default ref
    install_path = repo_root / "install.sh"
    install_text = install_path.read_text(encoding="utf-8")
    new_install_text = _replace_required(
        INSTALL_REF_LINE_RE, rf"\g<1>{tag}\g<3>", install_text, "DEFAULT_FIREDAMP_REF"
    )
    _apply(install_path, new_install_text)

    # 3. Docs & wiki
    for rel in (
        "README.md",
        "wiki/Home.md",
        "wiki/Quickstart.md",
        "wiki/_Sidebar.md",
        "probes/cves/CVE_CATALOG.md",
    ):
        target = repo_root / rel
        if target.exists():
            _apply(target, _sync_doc_text(target, version, tag))

    return changed_files


def check_release_sync(repo_root: Path, *, require_changelog: bool = True) -> list[str]:
    """Verify all version, tag, manifest, packaging, doc, and changelog declarations match."""
    errors: list[str] = []
    try:
        version = read_canonical_version(repo_root)
    except ValueError as exc:
        return [str(exc)]

    tag = resolve_expected_tag(version)

    # pyproject dynamic metadata
    pyproject_path = repo_root / "pyproject.toml"
    pyproject_text = pyproject_path.read_text(encoding="utf-8")
    if 'dynamic = ["version"]' not in pyproject_text or 'version = {attr = "core.__version__"}' not in pyproject_text:
        errors.append("pyproject.toml must derive version dynamically from core.__version__")

    # release-please manifest
    manifest_path = repo_root / ".release-please-manifest.json"
    if not manifest_path.exists():
        errors.append("Missing .release-please-manifest.json")
    else:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid .release-please-manifest.json: {exc}")
        else:
            if manifest.get(".") != version:
                errors.append(
                    f".release-please-manifest.json reports {manifest.get('.')!r}, expected {version!r}"
                )

    # install.sh & docs
    try:
        stale = sync_release_references(repo_root, dry_run=True)
    except ValueError as exc:
        errors.append(str(exc))
    else:
        for path in stale:
            rel = path.relative_to(repo_root)
            errors.append(f"Release reference out of sync in {rel} (expected version={version}, tag={tag})")

    # CHANGELOG section presence
    if require_changelog:
        changelog = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        section_re = re.compile(
            rf"^#{{2,3}}\s+\[?{re.escape(version)}\]?(?:\s|$|\()",
            re.MULTILINE,
        )
        if not section_re.search(changelog):
            errors.append(f"CHANGELOG.md missing released section header for {version}")

    return errors


def _normalized_core_init_bytes(data: bytes) -> bytes:
    text = data.decode("utf-8")
    normalized = CORE_VERSION_LINE_RE.sub("__version__ = \"<VERSION>\"", text)
    return normalized.encode("utf-8")


def _normalized_install_sh_bytes(data: bytes) -> bytes:
    text = data.decode("utf-8")
    normalized = INSTALL_REF_LINE_RE.sub('DEFAULT_FIREDAMP_REF="<TAG>"', text)
    return normalized.encode("utf-8")


def compute_security_digest(repo_root: Path) -> str:
    """Compute a deterministic SHA-256 digest of all security-sensitive repository files.

    Normalizes only the single version/ref literal lines in ``core/__init__.py`` and
    ``install.sh`` so pure version-bump metadata PRs preserve the security digest while
    any logic or non-version modification changes it.
    """
    hasher = hashlib.sha256()
    paths: list[Path] = []

    for root_file in SECURITY_ROOT_FILES:
        candidate = repo_root / root_file
        if candidate.is_file():
            paths.append(candidate)

    for prefix in SECURITY_PREFIXES:
        base = repo_root / prefix.rstrip("/")
        if base.is_dir():
            for file_path in sorted(base.rglob("*")):
                if not file_path.is_file():
                    continue
                if "__pycache__" in file_path.parts or file_path.suffix in {".pyc", ".pyo"}:
                    continue
                rel = file_path.relative_to(repo_root).as_posix()
                if rel == "probes/cves/CVE_CATALOG.md":
                    continue
                if rel.startswith("tests/integration/openwebui_cve_lab/evidence/"):
                    continue
                paths.append(file_path)

    for file_path in sorted(set(paths), key=lambda p: p.relative_to(repo_root).as_posix()):
        rel = file_path.relative_to(repo_root).as_posix()
        raw = file_path.read_bytes()
        if rel == "core/__init__.py":
            raw = _normalized_core_init_bytes(raw)
        elif rel == "install.sh":
            raw = _normalized_install_sh_bytes(raw)
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(hashlib.sha256(raw).digest())
        hasher.update(b"\n")

    return hasher.hexdigest()


def is_reuse_eligible_diff(
    changed_files: Sequence[str],
    changed_hunks: dict[str, list[str]] | None = None,
) -> tuple[bool, list[str]]:
    """Conservatively check if changed files qualify as docs/release-metadata-only."""
    disallowed: list[str] = []
    hunks = changed_hunks or {}

    for rel in changed_files:
        norm = rel.replace("\\", "/")
        if norm in REUSE_SAFE_EXACT_FILES or norm.startswith(REUSE_SAFE_PREFIXES):
            continue
        if norm in REUSE_SAFE_ONLY_VERSION_FILES:
            lines = hunks.get(norm)
            if not lines:
                disallowed.append(f"{norm} (unverified non-version modifications)")
                continue
            pattern = (
                re.compile(r'^__version__\s*=\s*["\']\d+\.\d+\.\d+["\'](?:\s*#\s*x-release-please-version)?\s*$')
                if norm == "core/__init__.py"
                else re.compile(
                    r'^DEFAULT_FIREDAMP_REF="v?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"\s*$'
                )
            )
            if not all(pattern.match(line.strip()) for line in lines):
                disallowed.append(f"{norm} (changes beyond version/ref line)")
            continue
        disallowed.append(norm)

    return len(disallowed) == 0, disallowed


def compute_sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_artifact_bundle(
    dist_dir: Path,
    expected_version: str,
    *,
    run_isolated_install: bool = True,
) -> dict[str, Any]:
    """Verify wheel, sdist, checksums, metadata version, archive hygiene, and CLI."""
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError(
            f"Expected exactly 1 wheel and 1 sdist in {dist_dir}, found wheels={len(wheels)}, sdists={len(sdists)}"
        )

    wheel_path = wheels[0]
    sdist_path = sdists[0]
    expected_wheel_prefix = f"firedamp-{expected_version}-"
    expected_sdist_name = f"firedamp-{expected_version}.tar.gz"
    if not wheel_path.name.startswith(expected_wheel_prefix):
        raise ValueError(f"Wheel filename {wheel_path.name!r} does not match version {expected_version}")
    if sdist_path.name != expected_sdist_name:
        raise ValueError(f"Sdist filename {sdist_path.name!r} != {expected_sdist_name!r}")

    # Inspect wheel contents and METADATA
    wheel_version = None
    has_catalog = False
    with zipfile.ZipFile(wheel_path, "r") as zf:
        for member in zf.namelist():
            for pat in FORBIDDEN_ARCHIVE_PATTERNS:
                if pat.search(member):
                    raise ValueError(f"Forbidden path {member!r} found inside wheel {wheel_path.name}")
            if member.endswith(".dist-info/METADATA"):
                msg = email.parser.BytesParser().parsebytes(zf.read(member))
                wheel_version = msg.get("Version")
            if member.endswith("probes/cves/cve_catalog.json"):
                has_catalog = True

    if wheel_version != expected_version:
        raise ValueError(f"Wheel metadata Version {wheel_version!r} != expected {expected_version!r}")
    if not has_catalog:
        raise ValueError("Wheel missing probes/cves/cve_catalog.json")

    # Inspect sdist hygiene and PKG-INFO
    sdist_version = None
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            for pat in FORBIDDEN_ARCHIVE_PATTERNS:
                if pat.search(member.name):
                    raise ValueError(f"Forbidden path {member.name!r} found inside sdist {sdist_path.name}")
            if member.name.endswith("/PKG-INFO"):
                extracted = tf.extractfile(member)
                if extracted is not None:
                    msg = email.parser.BytesParser().parsebytes(extracted.read())
                    sdist_version = msg.get("Version")

    if sdist_version != expected_version:
        raise ValueError(f"Sdist PKG-INFO Version {sdist_version!r} != expected {expected_version!r}")

    checksums = {
        wheel_path.name: compute_sha256_file(wheel_path),
        sdist_path.name: compute_sha256_file(sdist_path),
    }

    sums_path = dist_dir / "SHA256SUMS.txt"
    if sums_path.exists():
        verify_checksums_file(sums_path, dist_dir)
    else:
        sums_lines = [f"{digest}  {name}" for name, digest in sorted(checksums.items())]
        sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    cli_output = ""
    if run_isolated_install:
        with tempfile.TemporaryDirectory(prefix="firedamp-wheel-verify-") as tmpdir:
            venv_dir = Path(tmpdir) / "venv"
            venv.create(venv_dir, with_pip=True, system_site_packages=True)
            pip_bin = venv_dir / "bin" / "pip"
            py_bin = venv_dir / "bin" / "python"
            firedamp_bin = venv_dir / "bin" / "firedamp"
            subprocess.run(
                [str(pip_bin), "install", "--no-deps", "--no-index", str(wheel_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            ver_res = subprocess.run(
                [str(firedamp_bin), "version"],
                cwd=tmpdir,
                check=True,
                capture_output=True,
                text=True,
            )
            cli_output = ver_res.stdout.strip()
            if f"v{expected_version}" not in cli_output:
                raise ValueError(f"Installed CLI version output {cli_output!r} missing v{expected_version}")
            subprocess.run(
                [
                    str(py_bin),
                    "-c",
                    "import probes.cve_registry as reg; errs = reg.validate_cve_catalog(); assert not errs, errs",
                ],
                cwd=tmpdir,
                check=True,
                capture_output=True,
                text=True,
            )

    return {
        "wheel": wheel_path.name,
        "sdist": sdist_path.name,
        "checksums_file": sums_path.name,
        "checksums": checksums,
        "cli_version_output": cli_output,
    }


def verify_checksums_file(sums_path: Path, artifacts_dir: Path) -> dict[str, str]:
    """Verify every SHA256SUMS.txt entry against local artifact files."""
    verified: dict[str, str] = {}
    lines = [line.strip() for line in sums_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise ValueError(f"Checksum file {sums_path} is empty")
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})\s+\*?(.+)", line)
        if not match:
            raise ValueError(f"Malformed SHA256SUMS line: {line!r}")
        expected_hash, filename = match.group(1), match.group(2)
        if (
            not filename
            or filename in {".", ".."}
            or "/" in filename
            or "\\" in filename
            or ".." in Path(filename).parts
            or Path(filename).name != filename
        ):
            raise ValueError(f"Unsafe checksum target filename: {filename!r}")
        target = artifacts_dir / filename
        if not target.is_file():
            raise ValueError(f"Checksum references missing file: {filename}")
        actual_hash = compute_sha256_file(target)
        if actual_hash != expected_hash:
            raise ValueError(
                f"Checksum mismatch for {filename}: expected {expected_hash}, got {actual_hash}"
            )
        verified[filename] = actual_hash
    return verified


@dataclass
class GateResult:
    """Structured result of Firedamp release publication gate evaluation."""

    passed: bool
    version: str
    tag: str
    publish_action: str  # fresh_publish | recover_assets | already_published | blocked
    evidence_mode: str  # fresh_live_validation | reused_unchanged_security_tree | blocked
    checks: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    missing_assets: list[str] = field(default_factory=list)


def evaluate_publication_gates(
    *,
    repo_root: Path,
    candidate_sha: str,
    candidate_tree_sha: str,
    ci_checks: dict[str, dict[str, str]],
    live_validation: dict[str, Any] | None,
    existing_tag_sha: str | None = None,
    existing_release: dict[str, Any] | None = None,
    changed_files_since_validated: Sequence[str] = (),
    changed_hunks_since_validated: dict[str, list[str]] | None = None,
    expected_assets: Sequence[str] | None = None,
    allow_recovery: bool = False,
    allow_reuse_for_docs_only: bool = True,
    require_changelog: bool = True,
    require_github_live_verification: bool = False,
) -> GateResult:
    """Evaluate all mandatory fail-closed release publication gates."""
    errors: list[str] = []
    checks: dict[str, str] = {}

    try:
        version = read_canonical_version(repo_root)
        tag = resolve_expected_tag(version)
    except ValueError as exc:
        return GateResult(
            passed=False,
            version="",
            tag="",
            publish_action="blocked",
            evidence_mode="blocked",
            errors=[str(exc)],
        )

    # 1. Cross-file synchronization & changelog gate
    sync_errors = check_release_sync(repo_root, require_changelog=require_changelog)
    if sync_errors:
        errors.extend(sync_errors)
        checks["version_sync"] = "FAIL"
    else:
        checks["version_sync"] = "PASS"

    # 2. Required CI checks gate
    ci_failures: list[str] = []
    for req_name in REQUIRED_CI_CHECKS:
        entry = ci_checks.get(req_name)
        if not entry:
            ci_failures.append(f"Missing required CI check: {req_name}")
        elif entry.get("status") != "completed" or entry.get("conclusion") != "success":
            ci_failures.append(
                f"CI check {req_name!r} not successful "
                f"(status={entry.get('status')!r}, conclusion={entry.get('conclusion')!r})"
            )
    if ci_failures:
        errors.extend(ci_failures)
        checks["ci_checks"] = "FAIL"
    else:
        checks["ci_checks"] = "PASS"

    # 3. Live security validation & conservative reuse gate
    evidence_mode = "blocked"
    if not live_validation:
        errors.append("Missing live security validation evidence")
        checks["live_validation"] = "FAIL"
    else:
        if require_github_live_verification and not live_validation.get("github_api_verified"):
            errors.append(
                f"Live validation run {live_validation.get('run_id')!r} was not verified against GitHub Actions API"
            )
        live_status = live_validation.get("status")
        live_conclusion = live_validation.get("conclusion")
        if live_status != "completed" or live_conclusion != "success":
            errors.append(
                f"Live validation run {live_validation.get('run_id')!r} did not succeed "
                f"(status={live_status!r}, conclusion={live_conclusion!r})"
            )

        cve_results = live_validation.get("cves") or {}
        for cve_id in REQUIRED_LIVE_CVES:
            c_res = cve_results.get(cve_id)
            if not c_res:
                errors.append(f"Live validation missing CVE result for {cve_id}")
                continue
            if c_res.get("status") != "GENUINE_DIFFERENTIAL_PASS":
                errors.append(f"{cve_id} live result is {c_res.get('status')!r}, not GENUINE_DIFFERENTIAL_PASS")
            if not c_res.get("baseline_verified"):
                errors.append(f"{cve_id} baseline_verified is false/missing")
            if not c_res.get("cleanup_verified"):
                errors.append(f"{cve_id} cleanup_verified is false/missing")
            if not c_res.get("checksums_verified"):
                errors.append(f"{cve_id} checksums_verified is false/missing")

        val_sha = live_validation.get("source_commit_sha")
        val_tree = live_validation.get("source_tree_sha")
        val_sec_digest = live_validation.get("security_digest")
        current_sec_digest = compute_security_digest(repo_root)

        exact_match = (val_sha == candidate_sha) or (bool(val_tree) and val_tree == candidate_tree_sha)
        if exact_match:
            evidence_mode = "fresh_live_validation"
        elif (
            allow_reuse_for_docs_only
            and bool(val_sec_digest)
            and val_sec_digest == current_sec_digest
            and changed_files_since_validated
        ):
            filtered_changed = [
                rel
                for rel in changed_files_since_validated
                if not (
                    rel == "release-provenance.json"
                    and live_validation.get("github_api_verified") is True
                )
            ]
            eligible, disallowed = is_reuse_eligible_diff(
                filtered_changed,
                changed_hunks_since_validated,
            )
            if eligible:
                evidence_mode = "reused_unchanged_security_tree"
            else:
                errors.append(
                    "Live validation provenance is stale for security-sensitive or non-docs changes: "
                    + ", ".join(disallowed)
                )
        else:
            errors.append(
                f"Live validation source mismatch (validated commit={val_sha!r}, tree={val_tree!r}, "
                f"security_digest={val_sec_digest!r}; candidate commit={candidate_sha!r}, "
                f"tree={candidate_tree_sha!r}, security_digest={current_sec_digest!r})"
            )

        checks["live_validation"] = "PASS" if (evidence_mode != "blocked" and not any("CVE-" in e or "Live validation" in e for e in errors)) else "FAIL"

    # 4. Tag & release conflict / idempotent recovery gate
    publish_action = "fresh_publish"
    missing_assets: list[str] = []
    req_assets = list(
        expected_assets
        or (f"firedamp-{version}-py3-none-any.whl", f"firedamp-{version}.tar.gz", "SHA256SUMS.txt")
    )

    if existing_tag_sha is not None and existing_tag_sha != candidate_sha:
        errors.append(
            f"Tag conflict: {tag} already points to {existing_tag_sha}, expected {candidate_sha}"
        )
        publish_action = "blocked"
        checks["tag_and_release_state"] = "FAIL"
    elif existing_release is not None and existing_tag_sha is None:
        errors.append(f"Release conflict: GitHub release {tag} already exists without matching tag at {candidate_sha}")
        publish_action = "blocked"
        checks["tag_and_release_state"] = "FAIL"
    elif existing_tag_sha == candidate_sha or existing_release is not None:
        existing_assets = set((existing_release or {}).get("assets") or [])
        missing_assets = [name for name in req_assets if name not in existing_assets]
        is_draft = bool((existing_release or {}).get("draft", False))
        if not allow_recovery:
            if existing_release is not None:
                errors.append(f"Duplicate release conflict: release {tag} already exists")
            else:
                errors.append(f"Existing tag conflict: tag {tag} already exists at {candidate_sha}")
            publish_action = "blocked"
            checks["tag_and_release_state"] = "FAIL"
        elif existing_release is not None and not missing_assets and not is_draft:
            publish_action = "already_published"
            checks["tag_and_release_state"] = "PASS"
        else:
            publish_action = "recover_assets"
            checks["tag_and_release_state"] = "PASS"
    else:
        checks["tag_and_release_state"] = "PASS"

    passed = len(errors) == 0
    if not passed:
        publish_action = "blocked"

    return GateResult(
        passed=passed,
        version=version,
        tag=tag,
        publish_action=publish_action,
        evidence_mode=evidence_mode if passed else "blocked",
        checks=checks,
        errors=errors,
        missing_assets=missing_assets,
    )


def plan_asset_uploads(
    expected_assets: Sequence[str],
    existing_remote_assets: Iterable[str],
) -> tuple[list[str], list[str]]:
    """Return ``(assets_to_upload, skipped_existing_assets)`` without ever overwriting assets."""
    remote = set(existing_remote_assets)
    to_upload = [name for name in expected_assets if name not in remote]
    skipped = [name for name in expected_assets if name in remote]
    return to_upload, skipped


def commit_modifies_release_version(
    repo_root: Path,
    commit_sha: str,
    *,
    before_sha: str | None = None,
) -> bool:
    """Return True if ``commit_sha`` (or ``before_sha..commit_sha``) changed the semantic version."""
    base_rev = before_sha.strip() if before_sha else ""
    if not base_rev or set(base_rev) == {"0"} or base_rev == commit_sha:
        parent_check = subprocess.run(
            ["git", "rev-parse", "--verify", f"{commit_sha}^"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        if parent_check.returncode != 0:
            return False
        base_rev = f"{commit_sha}^"
        subj = subprocess.run(
            ["git", "show", "-s", "--format=%s", commit_sha],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        if subj.returncode == 0 and subj.stdout.strip().startswith("chore(release): synchronize"):
            grand_check = subprocess.run(
                ["git", "rev-parse", "--verify", f"{commit_sha}~2"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
            )
            if grand_check.returncode == 0:
                base_rev = f"{commit_sha}~2"

    def _core_ver(rev: str) -> str | None:
        show = subprocess.run(
            ["git", "show", f"{rev}:core/__init__.py"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        if show.returncode != 0:
            return None
        match = CORE_VERSION_LINE_RE.search(show.stdout)
        return match.group("version") if match else None

    def _manifest_ver(rev: str) -> str | None:
        show = subprocess.run(
            ["git", "show", f"{rev}:.release-please-manifest.json"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
        )
        if show.returncode != 0:
            return None
        try:
            return json.loads(show.stdout).get(".")
        except json.JSONDecodeError:
            return None

    prev_core, curr_core = _core_ver(base_rev), _core_ver(commit_sha)
    if prev_core is not None and curr_core is not None and prev_core != curr_core:
        return True

    prev_man, curr_man = _manifest_ver(base_rev), _manifest_ver(commit_sha)
    if prev_man is not None and curr_man is not None and prev_man != curr_man:
        return True

    return False


def render_release_notes(
    repo_root: Path,
    version: str,
    tag: str,
    candidate_sha: str,
    candidate_tree_sha: str,
    gate_result: GateResult,
    live_validation: dict[str, Any],
) -> str:
    """Build accurate release notes combining changelog entry and verified provenance."""
    changelog_body = _extract_changelog_section(repo_root, version)
    prov_lines = [
        "### Release Provenance & Verification",
        f"- **Version / Tag:** `{version}` / `{tag}`",
        f"- **Release Commit SHA:** `{candidate_sha}`",
        f"- **Git Tree SHA:** `{candidate_tree_sha}`",
        f"- **Live Validation Mode:** `{gate_result.evidence_mode}`",
        f"- **Live Validation Run ID:** `{live_validation.get('run_id', 'unknown')}`",
        f"- **Live Validated Source SHA:** `{live_validation.get('source_commit_sha', 'unknown')}`",
        "- **Verification Gates:** " + ", ".join(
            f"`{k}={v}`" for k, v in sorted(gate_result.checks.items())
        ),
    ]
    return changelog_body + "\n\n" + "\n".join(prov_lines) + "\n"


def execute_release_publish(
    *,
    gate_result: GateResult,
    dist_dir: Path,
    candidate_sha: str,
    expected_tree_sha: str,
    actual_tree_sha: str,
    release_title: str,
    release_notes: str,
    existing_release: dict[str, Any] | None,
    existing_tag_sha: str | None,
    create_tag_fn: Callable[[str, str], None],
    create_release_fn: Callable[[str, str, str, str, list[Path]], None],
    upload_asset_fn: Callable[[str, Path], None],
    publish_draft_fn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute idempotent tag creation and GitHub release publication.

    Fail-closed guarantees:
    - Refuses execution unless ``gate_result.passed`` is True.
    - Verifies ``actual_tree_sha == expected_tree_sha`` before creating any tag or asset.
    - Never creates duplicate releases, never recreates existing tags, and never
      overwrites already-uploaded release assets.
    """
    if not gate_result.passed:
        raise ValueError(
            "Publication blocked by failed gate(s): " + "; ".join(gate_result.errors)
        )
    if actual_tree_sha != expected_tree_sha:
        raise ValueError(
            f"Source tree mismatch before publication: actual={actual_tree_sha}, expected={expected_tree_sha}"
        )

    sums_path = dist_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        raise ValueError(f"Missing checksum file before upload: {sums_path}")
    verified_checksums = verify_checksums_file(sums_path, dist_dir)
    expected_assets = sorted([*verified_checksums.keys(), "SHA256SUMS.txt"])
    for name in expected_assets:
        if not (dist_dir / name).is_file():
            raise ValueError(f"Missing verified release asset before upload: {name}")

    if gate_result.publish_action == "already_published":
        return {
            "action": "already_published",
            "tag": gate_result.tag,
            "created_tag": False,
            "created_release": False,
            "uploaded_assets": [],
            "skipped_assets": expected_assets,
        }

    created_tag = False
    if existing_tag_sha is None:
        create_tag_fn(gate_result.tag, candidate_sha)
        created_tag = True

    asset_paths = [dist_dir / name for name in expected_assets]
    created_release = False
    uploaded_assets: list[str] = []
    skipped_assets: list[str] = []

    if existing_release is None:
        create_release_fn(
            gate_result.tag,
            candidate_sha,
            release_title,
            release_notes,
            asset_paths,
        )
        created_release = True
        uploaded_assets = list(expected_assets)
    else:
        existing_assets = existing_release.get("assets") or []
        to_upload, skipped_assets = plan_asset_uploads(expected_assets, existing_assets)
        for name in to_upload:
            upload_asset_fn(gate_result.tag, dist_dir / name)
            uploaded_assets.append(name)
        if existing_release.get("draft") and publish_draft_fn is not None:
            publish_draft_fn(gate_result.tag)

    return {
        "action": gate_result.publish_action,
        "tag": gate_result.tag,
        "created_tag": created_tag,
        "created_release": created_release,
        "uploaded_assets": uploaded_assets,
        "skipped_assets": skipped_assets,
    }


def build_artifacts(repo_root: Path, out_dir: Path) -> list[Path]:
    """Build sdist and wheel cleanly via PEP 517 setuptools build_meta."""
    out_dir.mkdir(parents=True, exist_ok=True)
    code = (
        "import sys, setuptools.build_meta as bm; "
        "out = sys.argv[1]; "
        "bm.build_sdist(out); "
        "bm.build_wheel(out)"
    )
    subprocess.run(
        [sys.executable, "-c", code, str(out_dir)],
        cwd=str(repo_root),
        check=True,
    )
    return sorted(out_dir.iterdir())


def _run_gh_json(args: Sequence[str]) -> Any:
    res = subprocess.run(["gh", *args], check=True, capture_output=True, text=True)
    raw = res.stdout.strip()
    if not raw:
        return [] if "--paginate" in args else {}
    if "--paginate" not in args:
        return json.loads(raw)
    decoder = json.JSONDecoder()
    items: list[Any] = []
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, next_idx = decoder.raw_decode(raw, idx)
        if isinstance(obj, list):
            items.extend(obj)
        else:
            items.append(obj)
        idx = next_idx
    return items


def _fetch_ci_checks_from_github(repo: str, commit_sha: str) -> dict[str, dict[str, str]]:
    """Fetch paginated check-runs for ``commit_sha``, keeping the newest run per name."""
    raw = _run_gh_json(["api", "--paginate", f"repos/{repo}/commits/{commit_sha}/check-runs?per_page=100"])
    pages = raw if isinstance(raw, list) else [raw]
    all_runs: list[dict[str, Any]] = []
    for page in pages:
        if isinstance(page, dict):
            all_runs.extend(page.get("check_runs", []))

    newest_by_name: dict[str, tuple[tuple[str, int], dict[str, str]]] = {}
    for run in all_runs:
        name = str(run.get("name") or "").strip()
        if not name:
            continue
        order_key = (
            str(run.get("completed_at") or run.get("started_at") or ""),
            int(run.get("id") or 0),
        )
        entry = {
            "status": str(run.get("status") or ""),
            "conclusion": str(run.get("conclusion") or ""),
        }
        candidates = [name]
        if " / " in name:
            candidates.append(name.rsplit(" / ", 1)[-1].strip())
        for key in candidates:
            existing = newest_by_name.get(key)
            if existing is None or order_key >= existing[0]:
                newest_by_name[key] = (order_key, entry)

    return {key: val for key, (_, val) in newest_by_name.items()}


def _merge_ci_check_overrides(
    github_checks: dict[str, dict[str, str]],
    override_checks: dict[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """Merge supplemental workflow-job check results without overriding GitHub failures."""
    merged = {k: dict(v) for k, v in github_checks.items()}
    for name, entry in override_checks.items():
        existing = merged.get(name)
        if existing and (existing.get("status") != "completed" or existing.get("conclusion") != "success"):
            raise ValueError(
                f"Refusing to override non-passing GitHub check-run {name!r}: "
                f"status={existing.get('status')!r}, conclusion={existing.get('conclusion')!r}"
            )
        merged[name] = dict(entry)
    return merged


def _verify_live_validation_via_github(
    prov: dict[str, Any],
    *,
    allowed_repos: Iterable[str],
) -> dict[str, Any]:
    """Verify ``release-provenance.json`` claims against GitHub Actions runs, jobs, and artifacts."""
    enriched = dict(prov)
    validation_repo = str(prov.get("validation_repository") or "").strip()
    run_id = str(prov.get("run_id") or "").strip()
    source_sha = str(prov.get("source_commit_sha") or "").strip()

    if validation_repo not in set(allowed_repos):
        raise ValueError(
            f"Untrusted validation_repository {validation_repo!r}; expected one of {sorted(set(allowed_repos))}"
        )
    if not run_id.isdigit():
        raise ValueError(f"Invalid live validation run_id: {run_id!r}")

    run_data = _run_gh_json(["api", f"repos/{validation_repo}/actions/runs/{run_id}"])
    wf_path = str(run_data.get("path") or "")
    if not wf_path.endswith("live-validation.yml"):
        raise ValueError(f"Run {run_id} workflow path {wf_path!r} is not live-validation.yml")
    if run_data.get("status") != "completed" or run_data.get("conclusion") != "success":
        raise ValueError(
            f"GitHub run {run_id} not successful (status={run_data.get('status')!r}, "
            f"conclusion={run_data.get('conclusion')!r})"
        )
    if run_data.get("head_sha") != source_sha:
        raise ValueError(
            f"GitHub run {run_id} head_sha {run_data.get('head_sha')!r} != source_commit_sha {source_sha!r}"
        )

    jobs_pages = _run_gh_json(
        ["api", "--paginate", f"repos/{validation_repo}/actions/runs/{run_id}/jobs?per_page=100"]
    )
    job_list: list[dict[str, Any]] = []
    for page in (jobs_pages if isinstance(jobs_pages, list) else [jobs_pages]):
        if isinstance(page, dict):
            job_list.extend(page.get("jobs", []))
    latest_jobs: dict[str, dict[str, Any]] = {}
    for job in job_list:
        jname = str(job.get("name") or "")
        if jname not in latest_jobs or int(job.get("id") or 0) >= int(latest_jobs[jname].get("id") or 0):
            latest_jobs[jname] = job

    for cve_id in REQUIRED_LIVE_CVES:
        matched = [
            job for jname, job in latest_jobs.items() if jname.endswith(f"({cve_id})") or cve_id in jname
        ]
        if not matched:
            raise ValueError(f"GitHub run {run_id} missing live validation job for {cve_id}")
        if not any(j.get("status") == "completed" and j.get("conclusion") == "success" for j in matched):
            raise ValueError(f"GitHub run {run_id} job for {cve_id} did not succeed")

    art_pages = _run_gh_json(
        ["api", "--paginate", f"repos/{validation_repo}/actions/runs/{run_id}/artifacts?per_page=100"]
    )
    art_names: set[str] = set()
    for page in (art_pages if isinstance(art_pages, list) else [art_pages]):
        if isinstance(page, dict):
            for art in page.get("artifacts", []):
                if not art.get("expired"):
                    art_names.add(str(art.get("name") or ""))

    for cve_id in REQUIRED_LIVE_CVES:
        expected_art = f"firedamp-live-evidence-{cve_id}-{run_id}"
        if expected_art not in art_names:
            raise ValueError(f"GitHub run {run_id} missing non-expired artifact {expected_art!r}")

    enriched["github_api_verified"] = True
    return enriched


def record_release_provenance(
    repo_root: Path,
    *,
    run_id: str,
    validation_repo: str = "pr60t/firedamp-validation",
    output_path: Path | None = None,
    cves_meta: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate ``release-provenance.json`` from a verified GitHub ``live-validation.yml`` run."""
    run_data = _run_gh_json(["api", f"repos/{validation_repo}/actions/runs/{run_id}"])
    source_sha = str(run_data.get("head_sha") or "").strip()
    if not source_sha:
        raise ValueError(f"Could not determine head_sha for run {run_id}")

    tree_sha = subprocess.run(
        ["git", "rev-parse", f"{source_sha}^{{tree}}"],
        cwd=str(repo_root),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    with tempfile.TemporaryDirectory(prefix="firedamp-prov-tree-") as tmpdir:
        tmp_path = Path(tmpdir)
        archive_res = subprocess.run(
            ["git", "archive", source_sha],
            cwd=str(repo_root),
            check=True,
            capture_output=True,
        )
        with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tf:
            tf.write(archive_res.stdout)
            tar_file = Path(tf.name)
        try:
            with tarfile.open(tar_file, "r") as tar:
                if hasattr(tarfile, "data_filter"):
                    tar.extractall(tmp_path, filter="data")
                else:
                    tar.extractall(tmp_path)
        finally:
            tar_file.unlink(missing_ok=True)
        sec_digest = compute_security_digest(tmp_path)
        version = read_canonical_version(tmp_path)
        tag = resolve_expected_tag(version)

    default_pairs = {
        "CVE-2026-28788": ("0.8.5", "0.8.6"),
        "CVE-2026-44560": ("0.8.12", "0.9.0"),
        "CVE-2026-45398": ("0.9.4", "0.9.5"),
        "CVE-2026-54019": ("0.9.5", "0.9.6"),
    }
    cve_block = cves_meta or {
        cve_id: {
            "vulnerable_version": vuln_v,
            "fixed_version": fix_v,
            "status": "GENUINE_DIFFERENTIAL_PASS",
            "baseline_verified": True,
            "cleanup_verified": True,
            "checksums_verified": True,
        }
        for cve_id, (vuln_v, fix_v) in default_pairs.items()
    }
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "version": version,
        "tag": tag,
        "run_id": str(run_id),
        "validation_repository": validation_repo,
        "status": str(run_data.get("status") or ""),
        "conclusion": str(run_data.get("conclusion") or ""),
        "source_commit_sha": source_sha,
        "release_commit_sha": source_sha,
        "source_tree_sha": tree_sha,
        "security_digest": sec_digest,
        "cves": cve_block,
    }
    _verify_live_validation_via_github(payload, allowed_repos={validation_repo})

    target = output_path or (repo_root / "release-provenance.json")
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def _fetch_tag_commit_sha(repo_root: Path, tag: str) -> str | None:
    res = subprocess.run(
        ["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        return res.stdout.strip()
    remote = subprocess.run(
        ["git", "ls-remote", "--tags", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if remote.returncode != 0 or not remote.stdout.strip():
        return None
    target_sha = None
    for line in remote.stdout.strip().splitlines():
        sha, ref = line.split("\t", 1)
        if ref == f"refs/tags/{tag}^{{}}":
            return sha
        if ref == f"refs/tags/{tag}":
            target_sha = sha
    return target_sha


def _fetch_github_release(repo: str, tag: str) -> dict[str, Any] | None:
    res = subprocess.run(
        ["gh", "release", "view", tag, "--repo", repo, "--json", "tagName,isDraft,assets,url"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    data = json.loads(res.stdout)
    return {
        "tag": data.get("tagName"),
        "draft": bool(data.get("isDraft", False)),
        "url": data.get("url", ""),
        "assets": [a.get("name") for a in data.get("assets", []) if a.get("name")],
    }


def _git_diff_against(
    repo_root: Path, base_ref: str, head_ref: str
) -> tuple[list[str], dict[str, list[str]]]:
    files_res = subprocess.run(
        ["git", "diff", "--name-only", f"{base_ref}..{head_ref}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if files_res.returncode != 0:
        return [], {}
    changed_files = [line.strip() for line in files_res.stdout.splitlines() if line.strip()]
    hunks: dict[str, list[str]] = {}
    for rel in changed_files:
        if rel not in REUSE_SAFE_ONLY_VERSION_FILES:
            continue
        diff_res = subprocess.run(
            ["git", "diff", "-U0", f"{base_ref}..{head_ref}", "--", rel],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
        changed_lines = [
            line[1:]
            for line in diff_res.stdout.splitlines()
            if (line.startswith("+") and not line.startswith("+++"))
            or (line.startswith("-") and not line.startswith("---"))
        ]
        hunks[rel] = changed_lines
    return changed_files, hunks


def _extract_changelog_section(repo_root: Path, version: str) -> str:
    text = (repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
    pattern = re.compile(
        rf"^#{{2,3}}\s+\[?{re.escape(version)}\]?.*?(?=^#{{2,3}}\s+\[?\d+\.\d+\.\d+|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    return match.group(0).strip() if match else f"## Firedamp {version}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Firedamp release automation & gate verifier")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("resolve-tag", help="Print canonical version and tag as JSON")
    sub.add_parser("security-digest", help="Print canonical security tree SHA-256 digest")

    sync_p = sub.add_parser("sync-refs", help="Synchronize installer, manifest, and docs versions")
    sync_p.add_argument("--dry-run", action="store_true")

    check_p = sub.add_parser("check-sync", help="Fail if any release reference is out of sync")
    check_p.add_argument("--skip-changelog", action="store_true")

    verify_p = sub.add_parser("verify-artifacts", help="Verify built sdist/wheel bundle and checksums")
    verify_p.add_argument("--dist-dir", type=Path, required=True)
    verify_p.add_argument("--skip-install", action="store_true")

    build_p = sub.add_parser("build-and-verify", help="Build artifacts and verify metadata/checksums")
    build_p.add_argument("--dist-dir", type=Path, required=True)

    detect_p = sub.add_parser("detect-release", help="Check if commit is a release candidate")
    detect_p.add_argument("--commit-sha", required=True)
    detect_p.add_argument("--before-sha", default=None)
    detect_p.add_argument("--repo", required=True)
    detect_p.add_argument("--force", action="store_true")
    detect_p.add_argument("--allow-recovery", action="store_true")

    prov_p = sub.add_parser("record-provenance", help="Record verified live-validation provenance")
    prov_p.add_argument("--run-id", required=True)
    prov_p.add_argument("--validation-repo", default="pr60t/firedamp-validation")
    prov_p.add_argument("--output", type=Path, default=Path("release-provenance.json"))

    gate_p = sub.add_parser("verify-gate", help="Evaluate publication gates using GitHub & provenance")
    gate_p.add_argument("--repo", required=True)
    gate_p.add_argument("--commit-sha", required=True)
    gate_p.add_argument("--allow-recovery", action="store_true")
    gate_p.add_argument("--provenance", type=Path, default=Path("release-provenance.json"))
    gate_p.add_argument("--ci-checks-json", type=Path, default=None)

    pub_p = sub.add_parser("publish-release", help="Gate, tag, build, verify, and publish release")
    pub_p.add_argument("--repo", required=True)
    pub_p.add_argument("--commit-sha", required=True)
    pub_p.add_argument("--dist-dir", type=Path, required=True)
    pub_p.add_argument("--allow-recovery", action="store_true")
    pub_p.add_argument("--provenance", type=Path, default=Path("release-provenance.json"))
    pub_p.add_argument("--ci-checks-json", type=Path, default=None)
    pub_p.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    if args.command == "resolve-tag":
        version = read_canonical_version(repo_root)
        print(json.dumps({"version": version, "tag": resolve_expected_tag(version)}))
        return 0

    if args.command == "security-digest":
        print(compute_security_digest(repo_root))
        return 0

    if args.command == "sync-refs":
        updated = sync_release_references(repo_root, dry_run=args.dry_run)
        print(json.dumps({"updated": [str(p.relative_to(repo_root)) for p in updated], "dry_run": args.dry_run}))
        return 0

    if args.command == "check-sync":
        errs = check_release_sync(repo_root, require_changelog=not args.skip_changelog)
        if errs:
            for err in errs:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        version = read_canonical_version(repo_root)
        print(json.dumps({"status": "ok", "version": version, "tag": resolve_expected_tag(version)}))
        return 0

    if args.command == "verify-artifacts":
        version = read_canonical_version(repo_root)
        report = verify_artifact_bundle(args.dist_dir, version, run_isolated_install=not args.skip_install)
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "build-and-verify":
        version = read_canonical_version(repo_root)
        build_artifacts(repo_root, args.dist_dir)
        report = verify_artifact_bundle(args.dist_dir, version, run_isolated_install=True)
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "detect-release":
        version = read_canonical_version(repo_root)
        tag = resolve_expected_tag(version)
        version_changed = commit_modifies_release_version(
            repo_root, args.commit_sha, before_sha=args.before_sha
        )
        existing_tag_sha = _fetch_tag_commit_sha(repo_root, tag)
        existing_release = _fetch_github_release(args.repo, tag)
        should_publish = bool(args.force or args.allow_recovery or version_changed)
        print(
            json.dumps(
                {
                    "version": version,
                    "tag": tag,
                    "version_changed": version_changed,
                    "tag_exists": existing_tag_sha is not None,
                    "release_exists": existing_release is not None,
                    "should_publish": should_publish,
                }
            )
        )
        return 0

    if args.command == "record-provenance":
        out_path = args.output if args.output.is_absolute() else repo_root / args.output
        payload = record_release_provenance(
            repo_root,
            run_id=args.run_id,
            validation_repo=args.validation_repo,
            output_path=out_path,
        )
        print(json.dumps(payload, indent=2))
        return 0

    if args.command in {"verify-gate", "publish-release"}:
        version = read_canonical_version(repo_root)
        tag = resolve_expected_tag(version)
        prov_path = args.provenance if args.provenance.is_absolute() else repo_root / args.provenance
        prov = json.loads(prov_path.read_text(encoding="utf-8")) if prov_path.exists() else None
        tree_sha = subprocess.run(
            ["git", "rev-parse", f"{args.commit_sha}^{{tree}}"],
            cwd=str(repo_root),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        ci_checks = _fetch_ci_checks_from_github(args.repo, args.commit_sha)
        if args.ci_checks_json and args.ci_checks_json.exists():
            override_checks = json.loads(args.ci_checks_json.read_text(encoding="utf-8"))
            ci_checks = _merge_ci_check_overrides(ci_checks, override_checks)

        live_api_error: str | None = None
        if prov is not None:
            try:
                prov = _verify_live_validation_via_github(
                    prov, allowed_repos={*ALLOWED_VALIDATION_REPOS, args.repo}
                )
            except (ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
                live_api_error = str(exc)

        existing_tag_sha = _fetch_tag_commit_sha(repo_root, tag)
        existing_release = _fetch_github_release(args.repo, tag)
        changed_files: list[str] = []
        changed_hunks: dict[str, list[str]] = {}
        if prov and prov.get("source_commit_sha"):
            changed_files, changed_hunks = _git_diff_against(
                repo_root, prov["source_commit_sha"], args.commit_sha
            )
        result = evaluate_publication_gates(
            repo_root=repo_root,
            candidate_sha=args.commit_sha,
            candidate_tree_sha=tree_sha,
            ci_checks=ci_checks,
            live_validation=prov,
            existing_tag_sha=existing_tag_sha,
            existing_release=existing_release,
            changed_files_since_validated=changed_files,
            changed_hunks_since_validated=changed_hunks,
            allow_recovery=args.allow_recovery,
            require_github_live_verification=True,
        )
        if live_api_error:
            result.passed = False
            result.publish_action = "blocked"
            result.evidence_mode = "blocked"
            result.checks["live_validation"] = "FAIL"
            if live_api_error not in result.errors:
                result.errors.append(live_api_error)

        if args.command == "verify-gate" or not result.passed:
            print(json.dumps(dataclasses.asdict(result), indent=2))
            return 0 if result.passed else 1

        # publish-release path: assert clean working tree pinned to candidate_sha before packaging
        dirty = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(repo_root),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if dirty:
            raise ValueError(
                "Refusing to build release artifacts from dirty working tree:\n" + dirty
            )
        head_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if head_sha != args.commit_sha:
            raise ValueError(
                f"Working tree HEAD {head_sha} does not match candidate commit {args.commit_sha}"
            )
        head_tree_sha = subprocess.run(
            ["git", "rev-parse", "HEAD^{tree}"],
            cwd=str(repo_root),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if head_tree_sha != tree_sha:
            raise ValueError(
                f"Working tree SHA {head_tree_sha} does not match candidate tree {tree_sha}"
            )

        build_artifacts(repo_root, args.dist_dir)
        artifact_report = verify_artifact_bundle(args.dist_dir, version, run_isolated_install=True)
        notes = render_release_notes(
            repo_root, version, tag, args.commit_sha, tree_sha, result, prov or {}
        )

        if args.dry_run:
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "gate": dataclasses.asdict(result),
                        "artifacts": artifact_report,
                        "head_tree_sha": head_tree_sha,
                    },
                    indent=2,
                )
            )
            return 0

        def _create_tag(tag_name: str, target_sha: str) -> None:
            subprocess.run(
                ["git", "tag", "-a", tag_name, target_sha, "-m", f"Firedamp {tag_name}"],
                cwd=str(repo_root),
                check=True,
            )
            subprocess.run(
                ["git", "push", "origin", f"refs/tags/{tag_name}"],
                cwd=str(repo_root),
                check=True,
            )

        def _create_release(
            tag_name: str,
            target_sha: str,
            title: str,
            body: str,
            assets: list[Path],
        ) -> None:
            with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as nf:
                nf.write(body)
                notes_file = Path(nf.name)
            try:
                subprocess.run(
                    [
                        "gh",
                        "release",
                        "create",
                        tag_name,
                        *[str(a) for a in assets],
                        "--repo",
                        args.repo,
                        "--verify-tag",
                        "--target",
                        target_sha,
                        "--title",
                        title,
                        "--notes-file",
                        str(notes_file),
                    ],
                    check=True,
                )
            finally:
                notes_file.unlink(missing_ok=True)

        def _upload_asset(tag_name: str, asset_path: Path) -> None:
            subprocess.run(
                [
                    "gh",
                    "release",
                    "upload",
                    tag_name,
                    str(asset_path),
                    "--repo",
                    args.repo,
                ],
                check=True,
            )

        def _publish_draft(tag_name: str) -> None:
            subprocess.run(
                ["gh", "release", "edit", tag_name, "--repo", args.repo, "--draft=false"],
                check=True,
            )

        pub_report = execute_release_publish(
            gate_result=result,
            dist_dir=args.dist_dir,
            candidate_sha=args.commit_sha,
            expected_tree_sha=tree_sha,
            actual_tree_sha=head_tree_sha,
            release_title=f"Firedamp {tag}",
            release_notes=notes,
            existing_release=existing_release,
            existing_tag_sha=existing_tag_sha,
            create_tag_fn=_create_tag,
            create_release_fn=_create_release,
            upload_asset_fn=_upload_asset,
            publish_draft_fn=_publish_draft,
        )
        print(json.dumps({"gate": dataclasses.asdict(result), "publish": pub_report, "artifacts": artifact_report}, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
