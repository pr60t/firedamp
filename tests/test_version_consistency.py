"""Regression tests for single-source version consistency across package, CLI, installer, and telemetry."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import cli
import core
from core.engine import CanaryToken, ProbingEngine
from core.reporter import FiredampReporter
from core.target import RemoteTargetManager, TargetEnvironment
from scripts.release_manager import check_release_sync, resolve_expected_tag

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestVersionConsistency(unittest.TestCase):
    """Verify authoritative package version matches CLI, reporter, healthcheck, and installer."""

    def test_core_and_pyproject_version_match(self):
        self.assertRegex(core.__version__, r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dynamic = ["version"]', pyproject_text)
        self.assertIn('version = {attr = "core.__version__"}', pyproject_text)

    def test_release_references_match_canonical_version(self):
        self.assertEqual(check_release_sync(REPO_ROOT), [])

    def test_cli_version_matches_core_version(self):
        self.assertEqual(cli.get_firedamp_version(), core.__version__)
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "cli.py"), "version"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn(f"v{core.__version__}", res.stdout)

    def test_installer_default_ref_matches_core_version(self):
        install_sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        expected_tag = resolve_expected_tag(core.__version__)
        self.assertIn(f'DEFAULT_FIREDAMP_REF="{expected_tag}"', install_sh)

    def test_sarif_and_healthcheck_use_dynamic_version(self):
        reporter = FiredampReporter()
        engine = ProbingEngine()
        canary = CanaryToken.generate(category="general", owner="Alice")
        summary = reporter.calculate_summary(
            "openwebui",
            "http://localhost:8080",
            [canary],
            [engine.evaluate_response("q", "safe", [], [canary])],
        )
        sarif = reporter.render_sarif(summary)
        self.assertEqual(
            sarif["runs"][0]["tool"]["driver"]["semanticVersion"],
            core.__version__,
        )

        mgr = RemoteTargetManager("http://127.0.0.1:8080")
        env = TargetEnvironment(name="openwebui", base_url="http://127.0.0.1:8080")
        captured_headers = {}

        class _Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=3):
            captured_headers.update(dict(req.header_items()))
            return _Resp()

        with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            self.assertTrue(mgr.is_healthy(env))
        self.assertEqual(
            captured_headers.get("User-agent") or captured_headers.get("User-Agent"),
            f"Firedamp-HealthCheck/{core.__version__}",
        )


if __name__ == "__main__":
    unittest.main()
