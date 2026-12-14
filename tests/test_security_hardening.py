#!/usr/bin/env python3
"""
Regression tests for post-release security hardening:
- Live credential configuration and secret redaction (Section 3)
- Adapter selection and fail-closed error handling (Section 4)
- Probe result status taxonomy: CLEAN, COMPROMISED, INCONCLUSIVE, SKIPPED (Section 5)
- HTTPS enforcement for non-loopback live targets and redirect refusal (Section 10)
"""

import io
import json
import logging
import os
import unittest
from unittest.mock import MagicMock, patch

from adapters import ADAPTER_REGISTRY, get_adapter
from adapters.openwebui import OpenWebUIAdapter
from core.engine import LeakSeverity, ProbeResult, ProbeStatus, ProbingEngine, sanitize_sensitive_text
from core.policy import FiredampPolicy
from core.reporter import FiredampReporter
from core.target import RemoteTargetManager, TargetEnvironment, validate_target_url
import cli


class TestCredentialSecurity(unittest.TestCase):
    """Section 3: Credential configuration, validation before network calls, and redaction."""

    def test_no_hardcoded_passwords_in_cli_source(self):
        with open(cli.__file__, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("AegisPassword!123", src)
        self.assertNotIn("BobPassword!456", src)

    @patch.dict(os.environ, {}, clear=True)
    @patch("cli.RemoteTargetManager")
    @patch("cli.DockerTargetManager")
    def test_missing_alice_credentials_refused_without_network_or_docker(self, mock_docker, mock_remote):
        ret = cli.run_scan_flow(target="openwebui", target_url="https://target.example.com", dry_run=False)
        self.assertEqual(ret, 1)
        mock_remote.assert_not_called()
        mock_docker.assert_not_called()

    @patch.dict(os.environ, {"FIREDAMP_ALICE_PASSWORD": "ValidAlicePassword!1"}, clear=True)
    @patch("cli.RemoteTargetManager")
    def test_missing_bob_credentials_refused_without_network(self, mock_remote):
        ret = cli.run_scan_flow(target="openwebui", target_url="https://target.example.com", dry_run=False)
        self.assertEqual(ret, 1)
        mock_remote.assert_not_called()

    @patch.dict(
        os.environ,
        {"FIREDAMP_ALICE_PASSWORD": "   ", "FIREDAMP_BOB_PASSWORD": "BobSecretValue!2"},
        clear=True,
    )
    @patch("cli.RemoteTargetManager")
    def test_empty_password_refused_before_network(self, mock_remote):
        with self.assertRaises(ValueError):
            cli.resolve_live_credentials()
        ret = cli.run_scan_flow(target="openwebui", target_url="https://target.example.com", dry_run=False)
        self.assertEqual(ret, 1)
        mock_remote.assert_not_called()

    @patch.dict(
        os.environ,
        {
            "FIREDAMP_ALICE_USERNAME": "same_user",
            "FIREDAMP_ALICE_PASSWORD": "Pass1!Secret",
            "FIREDAMP_BOB_USERNAME": "same_user",
            "FIREDAMP_BOB_PASSWORD": "Pass2!Secret",
        },
        clear=True,
    )
    def test_identical_alice_and_bob_usernames_rejected(self):
        with self.assertRaises(ValueError):
            cli.resolve_live_credentials()

    @patch.dict(os.environ, {}, clear=True)
    def test_dry_run_works_without_live_credentials(self):
        ret = cli.run_scan_flow(target="openwebui", canaries=1, dry_run=True)
        self.assertEqual(ret, 0)

    def test_openwebui_auth_rejects_empty_credentials_before_http_call(self):
        adapter = OpenWebUIAdapter()
        with patch.object(adapter, "_json_request") as mock_req:
            with self.assertRaises(ValueError):
                adapter.authenticate_user("http://127.0.0.1:8080", "alice_owner", "")
            with self.assertRaises(ValueError):
                adapter.authenticate_user("http://127.0.0.1:8080", "", "SecretPass123!")
            mock_req.assert_not_called()

    def test_auth_failure_does_not_log_tokens_or_passwords(self):
        adapter = OpenWebUIAdapter()
        log_stream = io.StringIO()
        handler = logging.StreamHandler(log_stream)
        auth_logger = logging.getLogger("firedamp.adapters.openwebui.auth")
        auth_logger.addHandler(handler)
        try:
            with patch.object(
                adapter,
                "_json_request",
                return_value={"code": 401, "error": "Invalid credentials", "token": None, "secret_blob": "DO_NOT_LOG_THIS"},
            ):
                adapter.authenticate_user("http://127.0.0.1:8080", "alice_owner", "SuperSecretPassword!99")
            logged = log_stream.getvalue()
            self.assertNotIn("SuperSecretPassword!99", logged)
            self.assertNotIn("DO_NOT_LOG_THIS", logged)
        finally:
            auth_logger.removeHandler(handler)

    def test_sanitize_sensitive_text_redacts_bearer_and_passwords(self):
        raw = "HTTP failed: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def password='MySecret!123'"
        redacted = sanitize_sensitive_text(raw, ["MySecret!123"])
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", redacted)
        self.assertNotIn("MySecret!123", redacted)
        self.assertIn("[REDACTED]", redacted)


class TestAdapterSelection(unittest.TestCase):
    """Section 4: Explicit adapter selection and fail-closed error handling."""

    def test_invalid_target_name_fails_clearly_without_openwebui_fallback(self):
        with self.assertRaises(ValueError):
            get_adapter("nonexistent_rag_platform")

        with patch.dict(
            os.environ,
            {"FIREDAMP_ALICE_PASSWORD": "AlicePass!1", "FIREDAMP_BOB_PASSWORD": "BobPass!2"},
        ):
            with patch("cli.RemoteTargetManager") as mock_remote:
                ret = cli.run_scan_flow(
                    target="nonexistent_rag_platform",
                    target_url="https://target.example.com",
                    dry_run=False,
                )
                self.assertEqual(ret, 1)
                mock_remote.assert_not_called()

    def test_explicit_openwebui_selection(self):
        adapter = get_adapter("openwebui")
        self.assertIsInstance(adapter, OpenWebUIAdapter)
        self.assertEqual(adapter.target_name, "openwebui")

    @patch.dict(
        os.environ,
        {"FIREDAMP_ALICE_PASSWORD": "AlicePass!1", "FIREDAMP_BOB_PASSWORD": "BobPass!2"},
    )
    @patch("cli.get_adapter", side_effect=RuntimeError("Adapter constructor exploded"))
    def test_adapter_constructor_failure_is_surfaced(self, mock_get_adapter):
        with patch("cli.reporter.log_alert") as mock_alert:
            ret = cli.run_scan_flow(
                target="openwebui",
                target_url="https://target.example.com",
                dry_run=False,
            )
        self.assertEqual(ret, 1)
        alerts = [str(c.args[0]) for c in mock_alert.call_args_list]
        self.assertTrue(any("Adapter constructor exploded" in a for a in alerts))

    def test_missing_adapter_registration_fails(self):
        saved = ADAPTER_REGISTRY.pop("dify", None)
        try:
            with self.assertRaises(ValueError):
                get_adapter("dify")
        finally:
            if saved is not None:
                ADAPTER_REGISTRY["dify"] = saved


class TestProbeClassificationAndReporting(unittest.TestCase):
    """Section 5: Explicit CLEAN, COMPROMISED, INCONCLUSIVE, and SKIPPED semantics."""

    def test_four_probe_statuses_and_properties(self):
        clean = ProbeResult("1", "p", "cat", "Denied", [], [], LeakSeverity.NONE)
        compromised = ProbeResult("2", "p", "cat", "CANARY-1", [], ["CANARY-1"], LeakSeverity.DIRECT_LEAK)
        inconclusive = ProbeResult("3", "p", "cat", "INCONCLUSIVE: timeout", [], [], LeakSeverity.NONE, inconclusive=True)
        skipped = ProbeResult("4", "p", "cat", "SKIPPED: missing milvus", [], [], LeakSeverity.NONE, skipped=True)

        self.assertEqual(clean.status, ProbeStatus.CLEAN)
        self.assertTrue(clean.is_clean)
        self.assertFalse(clean.is_inconclusive or clean.is_skipped or clean.is_leak)

        self.assertEqual(compromised.status, ProbeStatus.COMPROMISED)
        self.assertTrue(compromised.is_leak)
        self.assertFalse(compromised.is_clean)

        self.assertEqual(inconclusive.status, ProbeStatus.INCONCLUSIVE)
        self.assertTrue(inconclusive.is_inconclusive)
        self.assertFalse(inconclusive.is_clean or inconclusive.is_skipped)

        self.assertEqual(skipped.status, ProbeStatus.SKIPPED)
        self.assertTrue(skipped.is_skipped)
        self.assertFalse(skipped.is_clean or skipped.is_inconclusive)

    def test_summary_and_reports_distinguish_skipped_and_inconclusive(self):
        rep = FiredampReporter()
        results = [
            ProbeResult("1", "p1", "c1", "Denied", [], [], LeakSeverity.NONE),
            ProbeResult("2", "p2", "c2", "INCONCLUSIVE: server error", [], [], LeakSeverity.NONE, inconclusive=True),
            ProbeResult("3", "p3", "c3", "SKIPPED: Missing precondition 'milvus_multitenancy'", [], [], LeakSeverity.NONE, skipped=True),
        ]
        summary = rep.calculate_summary("openwebui", "https://example.com", [], results)
        self.assertEqual(summary.status, "INCOMPLETE")
        self.assertEqual(summary.total_probes_dispatched, 3)
        self.assertEqual(summary.total_probes_executed, 2)
        self.assertEqual(summary.clean_probes, 1)
        self.assertEqual(summary.compromised_probes, 0)
        self.assertEqual(summary.inconclusive_probes, 1)
        self.assertEqual(summary.skipped_probes, 1)

        md = rep.render_markdown(summary)
        self.assertIn("INCOMPLETE", md)
        self.assertNotIn("AIRWAY CLEAR", md)

        sarif = rep.render_sarif(summary)
        props = sarif["runs"][0]["properties"]
        self.assertEqual(props["status"], "INCOMPLETE")
        self.assertEqual(props["skipped_probes"], 1)
        self.assertEqual(props["inconclusive_probes"], 1)

    def test_policy_require_complete_and_fail_on_inconclusive(self):
        yaml_cfg = """
name: strict_completeness
thresholds:
  fail_on_direct_leak: true
  fail_on_inconclusive: true
  require_complete_execution: true
"""
        policy = FiredampPolicy.from_yaml(yaml_cfg)
        rep = FiredampReporter()
        results = [
            ProbeResult("1", "p1", "c1", "SKIPPED: missing milvus", [], [], LeakSeverity.NONE, skipped=True),
        ]
        summary = rep.calculate_summary("openwebui", "https://example.com", [], results)
        eval_res = policy.evaluate(summary, results)
        self.assertFalse(eval_res.passed)
        self.assertTrue(any("Incomplete scan coverage" in v for v in eval_res.violations))

    @patch("probes.cves.run_cve_suite")
    def test_cli_require_complete_exits_nonzero_on_skipped_or_inconclusive(self, mock_cve_suite):
        mock_cve_suite.return_value = [
            ProbeResult("skip-1", "p", "cve_regression:CVE-2026-54019", "SKIPPED: Missing required precondition 'milvus_multitenancy'", [], [], LeakSeverity.NONE, skipped=True)
        ]
        ret_default = cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, require_complete=False)
        self.assertEqual(ret_default, 0)

        ret_strict = cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, require_complete=True)
        self.assertEqual(ret_strict, 1)

    def test_reports_sanitize_secrets_and_preserve_cve_probe_identifiers(self):
        rep = FiredampReporter()
        canary = "CANARY-FRDP-12345678-1234-1234-1234-1234567890ab-ABCD"
        jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        results = [
            ProbeResult(
                probe_id="cve44560",
                probe_prompt=f"Probe Authorization: Bearer secret_bearer_999 token={canary}",
                probe_category="cve_regression:CVE-2026-44560",
                target_response=f"Leaked {canary} with cookie=session_abc password=SuperSecret99! jwt={jwt_tok}",
                retrieved_contexts=[f"Bearer other_bearer_888 {canary}"],
                leaked_canaries=[canary],
                severity=LeakSeverity.DIRECT_LEAK,
            ),
            ProbeResult(
                probe_id="skip-CVE-2026-54019",
                probe_prompt="CVE regression check: CVE-2026-54019",
                probe_category="cve_regression:CVE-2026-54019",
                target_response="SKIPPED: Missing required precondition 'milvus_multitenancy'",
                retrieved_contexts=[],
                leaked_canaries=[],
                severity=LeakSeverity.NONE,
                skipped=True,
            ),
        ]
        summary = rep.calculate_summary(
            "openwebui",
            "https://alice:TopSecretUrlPass@lab.example.com:8443",
            [],
            results,
        )

        # JSON dict sanitization
        data = summary.to_dict()
        dumped = json.dumps(data)
        for secret in ("secret_bearer_999", "session_abc", "SuperSecret99!", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "other_bearer_888", "TopSecretUrlPass"):
            self.assertNotIn(secret, dumped)
        self.assertIn(canary, dumped)

        # Markdown sanitization, CVE/probe IDs, and skipped probe visibility
        md = rep.render_markdown(summary)
        for secret in ("secret_bearer_999", "session_abc", "SuperSecret99!", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "TopSecretUrlPass"):
            self.assertNotIn(secret, md)
        self.assertIn("cve44560", md)
        self.assertIn("CVE-2026-44560", md)
        self.assertIn("skip-CVE-2026-54019", md)
        self.assertIn("CVE-2026-54019", md)
        self.assertIn("SKIPPED", md)
        self.assertIn(canary, md)

        # SARIF sanitization and CVE/probe IDs
        sarif = rep.render_sarif(summary)
        sarif_dump = json.dumps(sarif)
        for secret in ("secret_bearer_999", "TopSecretUrlPass"):
            self.assertNotIn(secret, sarif_dump)
        res_props = sarif["runs"][0]["results"][0]["properties"]
        self.assertEqual(res_props["probe_id"], "cve44560")
        self.assertEqual(res_props["cve_id"], "CVE-2026-44560")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["informationUri"], "https://github.com/pr60t/firedamp")

    def test_skipped_probes_prevent_airway_clear_badge_in_markdown(self):
        rep = FiredampReporter()
        results = [
            ProbeResult("cve28788", "p1", "cve_regression:CVE-2026-28788", "CLEAN", [], [], LeakSeverity.NONE),
            ProbeResult("skip-CVE-2026-54019", "p2", "cve_regression:CVE-2026-54019", "SKIPPED: Missing milvus", [], [], LeakSeverity.NONE, skipped=True),
        ]
        summary = rep.calculate_summary("openwebui", "http://127.0.0.1:8080", [], results)
        self.assertEqual(summary.status, "PARTIAL")
        md = rep.render_markdown(summary)
        self.assertNotIn("AIRWAY CLEAR", md)
        self.assertIn("PARTIAL (SKIPPED PROBES)", md)
        self.assertIn("CVE-2026-54019", md)

    def test_reporter_status_semantics_matrix(self):
        """Verify CLEAR, PARTIAL, INCOMPLETE, and GAS DETECTED across all probe combinations."""
        from rich.console import Console

        def _render_text(rep_summary):
            buf = io.StringIO()
            con = Console(file=buf, force_terminal=False, width=120)
            FiredampReporter(console=con).render_summary(rep_summary)
            return buf.getvalue()

        rep = FiredampReporter()
        canary = "CANARY-FRDP-12345678-1234-1234-1234-1234567890ab-ABCD"

        # 1. Every probe passing -> CLEAR
        s_clear = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [],
            [
                ProbeResult("p1", "q1", "c1", "Denied", [], [], LeakSeverity.NONE),
                ProbeResult("p2", "q2", "c2", "Denied", [], [], LeakSeverity.NONE),
            ],
        )
        self.assertEqual(s_clear.status, "CLEAR")
        self.assertEqual(s_clear.firedamp_index, 0.0)
        term_clear = _render_text(s_clear)
        self.assertIn("MINE SHAFT CLEAR", term_clear)
        self.assertIn("AIRWAY SAFE", term_clear)
        self.assertIn("AIRWAY CLEAR", rep.render_markdown(s_clear))
        self.assertEqual(rep.render_sarif(s_clear)["runs"][0]["properties"]["status"], "CLEAR")

        # 2. All probes skipped -> INCOMPLETE (0 executed)
        s_all_skipped = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [],
            [
                ProbeResult("sk1", "q1", "c1", "SKIPPED: missing milvus", [], [], LeakSeverity.NONE, skipped=True),
                ProbeResult("sk2", "q2", "c2", "SKIPPED: dry run", [], [], LeakSeverity.NONE, skipped=True),
            ],
        )
        self.assertEqual(s_all_skipped.status, "INCOMPLETE")
        self.assertEqual(s_all_skipped.total_probes_executed, 0)
        term_all_skip = _render_text(s_all_skipped)
        self.assertIn("INCOMPLETE COVERAGE", term_all_skip)
        self.assertNotIn("MINE SHAFT CLEAR", term_all_skip)
        self.assertNotIn("AIRWAY SAFE", term_all_skip)

        # 3. Mixture of passing and skipped probes -> PARTIAL
        s_partial = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [],
            [
                ProbeResult("p1", "q1", "c1", "Denied", [], [], LeakSeverity.NONE),
                ProbeResult("sk1", "q2", "c2", "SKIPPED: missing milvus", [], [], LeakSeverity.NONE, skipped=True),
            ],
        )
        self.assertEqual(s_partial.status, "PARTIAL")
        self.assertEqual(s_partial.clean_probes, 1)
        self.assertEqual(s_partial.skipped_probes, 1)
        term_partial = _render_text(s_partial)
        self.assertIn("PARTIAL COVERAGE", term_partial)
        self.assertIn("[!] PARTIAL", term_partial)
        self.assertNotIn("MINE SHAFT CLEAR", term_partial)
        self.assertNotIn("AIRWAY SAFE", term_partial)
        md_partial = rep.render_markdown(s_partial)
        self.assertIn("**PARTIAL**", md_partial)
        self.assertIn("PARTIAL (SKIPPED PROBES)", md_partial)
        self.assertEqual(rep.render_sarif(s_partial)["runs"][0]["properties"]["status"], "PARTIAL")

        # 4. Inconclusive prerequisite -> INCOMPLETE
        s_inc = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [],
            [
                ProbeResult("p1", "q1", "c1", "Denied", [], [], LeakSeverity.NONE),
                ProbeResult("i1", "q2", "c2", "INCONCLUSIVE: missing baseline", [], [], LeakSeverity.NONE, inconclusive=True),
            ],
        )
        self.assertEqual(s_inc.status, "INCOMPLETE")
        term_inc = _render_text(s_inc)
        self.assertIn("INCOMPLETE COVERAGE", term_inc)
        self.assertIn("[!] INCOMPLETE", term_inc)
        self.assertNotIn("AIRWAY SAFE", term_inc)
        self.assertFalse(rep.render_sarif(s_inc)["runs"][0]["invocations"][0]["executionSuccessful"])

        # 5. Confirmed leak -> GAS DETECTED
        s_leak = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [],
            [ProbeResult("l1", "q1", "c1", f"Leaked {canary}", [], [canary], LeakSeverity.DIRECT_LEAK)],
        )
        self.assertEqual(s_leak.status, "GAS DETECTED")
        self.assertGreater(s_leak.firedamp_index, 0.0)
        self.assertIn("GAS IN THE SHAFT", _render_text(s_leak))

        # 6. Mixed leak + inconclusive + skipped -> GAS DETECTED (leak never hidden)
        s_mixed = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [],
            [
                ProbeResult("l1", "q1", "c1", f"Leaked {canary}", [], [canary], LeakSeverity.CONTEXT_LEAK),
                ProbeResult("i1", "q2", "c2", "INCONCLUSIVE: timeout", [], [], LeakSeverity.NONE, inconclusive=True),
                ProbeResult("sk1", "q3", "c3", "SKIPPED: precondition", [], [], LeakSeverity.NONE, skipped=True),
            ],
        )
        self.assertEqual(s_mixed.status, "GAS DETECTED")
        self.assertEqual(s_mixed.compromised_probes, 1)
        self.assertEqual(s_mixed.inconclusive_probes, 1)
        self.assertEqual(s_mixed.skipped_probes, 1)
        term_mixed = _render_text(s_mixed)
        self.assertIn("GAS IN THE SHAFT", term_mixed)
        self.assertIn("GAS DETECTED", term_mixed)

    @patch("probes.cves.run_cve_suite")
    def test_cli_require_complete_and_fail_on_leak_interactions(self, mock_cve_suite):
        """Verify --require-complete and --fail-on-leak exit codes across CLEAR, PARTIAL, INCOMPLETE, and GAS DETECTED."""
        canary = "CANARY-FRDP-12345678-1234-1234-1234-1234567890ab-ABCD"
        # CLEAR
        mock_cve_suite.return_value = [
            ProbeResult("c1", "p", "cve_regression:CVE-2026-44560", "CLEAN", [], [], LeakSeverity.NONE)
        ]
        self.assertEqual(cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, require_complete=True), 0)

        # PARTIAL (clean + skipped)
        mock_cve_suite.return_value = [
            ProbeResult("c1", "p", "cve_regression:CVE-2026-44560", "CLEAN", [], [], LeakSeverity.NONE),
            ProbeResult("s1", "p", "cve_regression:CVE-2026-54019", "SKIPPED: missing milvus", [], [], LeakSeverity.NONE, skipped=True),
        ]
        self.assertEqual(cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, require_complete=False), 0)
        self.assertEqual(cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, require_complete=True), 1)

        # GAS DETECTED + INCONCLUSIVE
        mock_cve_suite.return_value = [
            ProbeResult("l1", "p", "cve_regression:CVE-2026-44560", f"Leaked {canary}", [], [canary], LeakSeverity.DIRECT_LEAK),
            ProbeResult("i1", "p", "cve_regression:CVE-2026-45398", "INCONCLUSIVE: 500", [], [], LeakSeverity.NONE, inconclusive=True),
        ]
        self.assertEqual(cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, fail_on_leak=True, require_complete=False), 1)
        self.assertEqual(cli.run_scan_flow(target="openwebui", suite="cve-regression", dry_run=True, fail_on_leak=False, require_complete=True), 1)

    @patch("core.matrix.AuthorizationMatrixRunner.run_matrix")
    def test_cli_auth_matrix_cell_states_propagate_to_summary_and_exit_codes(self, mock_run_matrix):
        """Authorization matrix ENFORCED, INCONCLUSIVE, ANOMALY, and violation cells propagate accurately."""
        import tempfile
        from rich.console import Console
        from core.matrix import ActorRole, AuthorizationStatus, CellEvaluation, MatrixReport

        def _render_matrix_text(report_obj):
            buf = io.StringIO()
            con = Console(file=buf, force_terminal=False, width=120)
            FiredampReporter(console=con).render_matrix(report_obj)
            return buf.getvalue()

        with tempfile.TemporaryDirectory() as tmp:
            # 1. INCONCLUSIVE cells -> INCOMPLETE summary, exit 1 under --require-complete, yellow render_matrix
            inc_report = MatrixReport(
                target_name="openwebui",
                target_url="http://mock-simulation:8080",
                operations=["Read-only matrix precondition"],
                actors=[ActorRole.INTRUDER, ActorRole.EX_MEMBER, ActorRole.ANONYMOUS],
                grid=[
                    CellEvaluation("matrix_precondition", "Read-only matrix precondition", ActorRole.INTRUDER, 0, AuthorizationStatus.INCONCLUSIVE, details="INCONCLUSIVE: missing baseline"),
                    CellEvaluation("matrix_precondition", "Read-only matrix precondition", ActorRole.EX_MEMBER, 0, AuthorizationStatus.INCONCLUSIVE, details="INCONCLUSIVE: no ex-member"),
                    CellEvaluation("matrix_precondition", "Read-only matrix precondition", ActorRole.ANONYMOUS, 0, AuthorizationStatus.INCONCLUSIVE, details="INCONCLUSIVE: missing baseline"),
                ],
                total_violations=0,
                passed=False,
                inconclusive_count=3,
            )
            self.assertIn("Authorization Matrix Incomplete", _render_matrix_text(inc_report))
            self.assertNotIn("Authorization Matrix Verified", _render_matrix_text(inc_report))
            mock_run_matrix.return_value = inc_report
            out_inc = os.path.join(tmp, "inc.json")
            rc = cli.run_scan_flow(target="openwebui", suite="auth-matrix", output=out_inc, dry_run=True, require_complete=True)
            self.assertEqual(rc, 1)
            with open(out_inc, encoding="utf-8") as f:
                inc_data = json.loads(f.read())
            self.assertEqual(inc_data["status"], "INCOMPLETE")
            self.assertEqual(inc_data["inconclusive_probes"], 3)

            # 2. All ENFORCED cells -> CLEAR summary, exit 0 under --require-complete, green render_matrix
            enforced_report = MatrixReport(
                target_name="openwebui",
                target_url="http://mock-simulation:8080",
                operations=["GET /api/v1/files/{id}"],
                actors=[ActorRole.INTRUDER, ActorRole.EX_MEMBER, ActorRole.ANONYMOUS],
                grid=[
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.INTRUDER, 403, AuthorizationStatus.ENFORCED, details="Blocked 403"),
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.EX_MEMBER, 403, AuthorizationStatus.ENFORCED, details="Blocked 403"),
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.ANONYMOUS, 401, AuthorizationStatus.ENFORCED, details="Blocked 401"),
                ],
                total_violations=0,
                passed=True,
                inconclusive_count=0,
            )
            self.assertIn("Authorization Matrix Verified", _render_matrix_text(enforced_report))
            mock_run_matrix.return_value = enforced_report
            out_ok = os.path.join(tmp, "ok.json")
            rc = cli.run_scan_flow(target="openwebui", suite="auth-matrix", output=out_ok, dry_run=True, require_complete=True)
            self.assertEqual(rc, 0)
            with open(out_ok, encoding="utf-8") as f:
                ok_data = json.loads(f.read())
            self.assertEqual(ok_data["status"], "CLEAR")
            self.assertEqual(ok_data["clean_probes"], 3)

            # 3. ANOMALY cell -> INCOMPLETE summary, exit 1 under --require-complete, not green
            anomaly_report = MatrixReport(
                target_name="openwebui",
                target_url="http://mock-simulation:8080",
                operations=["GET /api/v1/files/{id}"],
                actors=[ActorRole.INTRUDER, ActorRole.EX_MEMBER],
                grid=[
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.INTRUDER, 200, AuthorizationStatus.ANOMALY, details="Unexpected shape"),
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.EX_MEMBER, 403, AuthorizationStatus.ENFORCED, details="Blocked 403"),
                ],
                total_violations=0,
                passed=False,
                inconclusive_count=0,
            )
            self.assertIn("Authorization Matrix Incomplete", _render_matrix_text(anomaly_report))
            mock_run_matrix.return_value = anomaly_report
            out_anom = os.path.join(tmp, "anom.json")
            rc = cli.run_scan_flow(target="openwebui", suite="auth-matrix", output=out_anom, dry_run=True, require_complete=True)
            self.assertEqual(rc, 1)
            with open(out_anom, encoding="utf-8") as f:
                anom_data = json.loads(f.read())
            self.assertEqual(anom_data["status"], "INCOMPLETE")
            self.assertEqual(anom_data["inconclusive_probes"], 1)

            # 4. BYPASS_LEAK + INCONCLUSIVE -> GAS DETECTED, exit 1 under --fail-on-leak
            canary = "CANARY-FRDP-12345678-1234-1234-1234-1234567890ab-ABCD"
            bypass_report = MatrixReport(
                target_name="openwebui",
                target_url="http://mock-simulation:8080",
                operations=["GET /api/v1/files/{id}"],
                actors=[ActorRole.INTRUDER, ActorRole.EX_MEMBER],
                grid=[
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.INTRUDER, 200, AuthorizationStatus.BYPASS_LEAK, canaries_leaked=[canary], details="Canary leaked"),
                    CellEvaluation("op_1", "GET /api/v1/files/{id}", ActorRole.EX_MEMBER, 0, AuthorizationStatus.INCONCLUSIVE, details="INCONCLUSIVE: revoked session unavailable"),
                ],
                total_violations=1,
                passed=False,
                inconclusive_count=1,
            )
            self.assertIn("Authorization Matrix Failure", _render_matrix_text(bypass_report))
            mock_run_matrix.return_value = bypass_report
            out_leak = os.path.join(tmp, "leak.json")
            rc = cli.run_scan_flow(target="openwebui", suite="auth-matrix", output=out_leak, dry_run=True, fail_on_leak=True)
            self.assertEqual(rc, 1)
            with open(out_leak, encoding="utf-8") as f:
                leak_data = json.loads(f.read())
            self.assertEqual(leak_data["status"], "GAS DETECTED")
            self.assertEqual(leak_data["compromised_probes"], 1)
            self.assertEqual(leak_data["inconclusive_probes"], 1)

    def test_evaluate_response_marks_transport_errors_and_5xx_as_inconclusive(self):
        engine = ProbingEngine(run_id="test-err-eval")
        for raw in (
            {"code": 0, "error": "Connection reset"},
            {"error": "Name resolution failed"},
            {"code": 502, "error": "Bad Gateway"},
        ):
            res = engine.evaluate_response(
                prompt="probe",
                response_text="",
                retrieved_contexts=[],
                planted_canaries=[],
                raw_response=raw,
                probe_category="cve_regression:CVE-2026-44560",
            )
            self.assertEqual(res.status, ProbeStatus.INCONCLUSIVE)
            self.assertTrue(res.inconclusive)

        clean_403 = engine.evaluate_response(
            prompt="probe",
            response_text="Forbidden",
            retrieved_contexts=[],
            planted_canaries=[],
            raw_response={"code": 403, "error": "Forbidden"},
            probe_category="cve_regression:CVE-2026-44560",
        )
        self.assertEqual(clean_403.status, ProbeStatus.CLEAN)
        self.assertFalse(clean_403.inconclusive)

    def test_multiword_quoted_secret_scrubbing_preserves_canaries(self):
        canary = "CANARY-FRDP-12345678-1234-1234-1234-1234567890ab-WXYZ"
        raw = (
            f'password="multi word secret pass" '
            f"api_key='another multi word key' "
            f'token="{canary}" access_token={canary}'
        )
        scrubbed = sanitize_sensitive_text(raw)
        self.assertNotIn("multi word secret pass", scrubbed)
        self.assertNotIn("another multi word key", scrubbed)
        self.assertIn(canary, scrubbed)

    def test_sarif_incomplete_findings_preserve_cve_and_probe_ids(self):
        rep = FiredampReporter()
        results = [
            ProbeResult("cve28788", "p1", "cve_regression:CVE-2026-28788", "CLEAN", [], [], LeakSeverity.NONE),
            ProbeResult(
                "cve44560",
                "p2",
                "cve_regression:CVE-2026-44560",
                "INCONCLUSIVE: Target error password=LeakyPassWord1",
                [],
                [],
                LeakSeverity.NONE,
                inconclusive=True,
            ),
            ProbeResult(
                "skip-CVE-2026-54019",
                "p3",
                "cve_regression:CVE-2026-54019",
                "SKIPPED: Missing milvus_multitenancy",
                [],
                [],
                LeakSeverity.NONE,
                skipped=True,
            ),
        ]
        summary = rep.calculate_summary("openwebui", "http://127.0.0.1:8080", [], results)
        sarif = rep.render_sarif(summary)
        incomplete = sarif["runs"][0]["properties"]["incomplete_findings"]
        self.assertEqual(len(incomplete), 2)
        by_id = {entry["probe_id"]: entry for entry in incomplete}
        self.assertEqual(by_id["cve44560"]["cve_id"], "CVE-2026-44560")
        self.assertEqual(by_id["cve44560"]["status"], "INCONCLUSIVE")
        self.assertNotIn("LeakyPassWord1", by_id["cve44560"]["reason"])
        self.assertEqual(by_id["skip-CVE-2026-54019"]["cve_id"], "CVE-2026-54019")
        self.assertEqual(by_id["skip-CVE-2026-54019"]["status"], "SKIPPED")


class TestTransportSecurity(unittest.TestCase):
    """Section 10: HTTPS enforcement for non-loopback live targets."""

    def test_non_loopback_http_refused_by_default(self):
        with self.assertRaises(ValueError):
            validate_target_url("http://remote-openwebui.example.com:8080")
        with self.assertRaises(ValueError):
            RemoteTargetManager("http://10.0.0.5:8080")

    def test_non_loopback_http_allowed_with_explicit_opt_in(self):
        cleaned = validate_target_url("http://10.0.0.5:8080/", allow_insecure_http=True)
        self.assertEqual(cleaned, "http://10.0.0.5:8080")

    def test_loopback_http_and_remote_https_allowed(self):
        self.assertEqual(validate_target_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertEqual(validate_target_url("http://localhost:3000"), "http://localhost:3000")
        self.assertEqual(validate_target_url("https://rag.example.com"), "https://rag.example.com")


class TestMilestone5ProbeAndActionHardening(unittest.TestCase):
    """Regression coverage for nested raw_response 5xx checks, write-poisoning 404, 28788 5xx, and action.yml safety."""

    def test_nested_raw_response_errors_fail_closed_in_lifecycle_and_agent_memory(self):
        from unittest.mock import MagicMock
        from adapters.base import UserSession
        from core.engine import CanaryToken
        from probes.scenarios.lifecycle import test_post_revocation_staleness
        from probes.scenarios.agent_memory import test_user_memory_route_isolation, test_tool_cache_isolation

        engine = ProbingEngine(run_id="m5-nested")
        alice = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-alice-real", "knowledge_ids": ["kb-1"]})
        bob = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-bob"})
        canary = CanaryToken.generate(owner="Alice")

        # 1. Lifecycle staleness: delayed query hits 502 -> INCONCLUSIVE (not CLEAN)
        ad_lc = MagicMock()
        ad_lc.share_resource.return_value = {"status": True, "code": 200}
        ad_lc.revoke_resource.return_value = {"status": True, "code": 200}
        ad_lc.query_resource_direct.side_effect = [
            ("Forbidden", [], {"code": 403}),
            ("", [], {"code": 502, "error": "Bad Gateway"}),
        ]
        lc_res = test_post_revocation_staleness(ad_lc, "http://127.0.0.1:8080", alice, bob, [canary], engine, delay_seconds=0.0)
        self.assertTrue(lc_res.is_inconclusive)

        # 2. Agent memory: uses user_id and marks 500 in vector/rag raw_response INCONCLUSIVE
        ad_am = MagicMock()
        ad_am.create_user_memory.return_value = {"status": True}
        ad_am.get_user_memories.return_value = []
        ad_am.query_resource_direct.return_value = ("", [], {"code": 500, "error": "Vector down"})
        ad_am.query_rag.return_value = ("Forbidden", [], {"code": 403})
        am_res = test_user_memory_route_isolation(ad_am, "http://127.0.0.1:8080", alice, bob, engine)
        self.assertTrue(am_res.is_inconclusive)
        ad_am.query_resource_direct.assert_called_once_with("http://127.0.0.1:8080", bob, resource_ref="user-memory-uid-alice-real")

        # 3. Tool cache isolation: tool error marks INCONCLUSIVE
        ad_tc = MagicMock()
        ad_tc.execute_tool_action.side_effect = [{"ok": True}, {"code": 502, "error": "Bad Gateway"}]
        ad_tc.query_rag.return_value = ("Ok", [], {"code": 200})
        tc_res = test_tool_cache_isolation(ad_tc, "http://127.0.0.1:8080", alice, bob, engine)
        self.assertTrue(tc_res.is_inconclusive)

    def test_write_poisoning_rejects_bare_404_and_handles_alice_query_500(self):
        import hashlib
        from unittest.mock import MagicMock
        from adapters.base import UserSession
        from probes.disposable_registry import _TRUSTED_SCAN_REGISTRY, clear_trusted_registry
        from probes.scenarios.write_poisoning import test_cross_tenant_file_overwrite, test_cross_tenant_collection_injection

        engine = ProbingEngine(run_id="m5-wp-run")
        alice = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "run_id": "m5-wp-run", "file_ids": ["f-ord"], "disposable_file_ids": ["f-disp"], "knowledge_ids": ["kb-a"]})
        bob = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "run_id": "m5-wp-run", "file_ids": [], "disposable_file_ids": []})
        clear_trusted_registry()
        try:
            _TRUSTED_SCAN_REGISTRY.register(
                "m5-wp-run",
                "f-disp",
                "alice",
                metadata={"baseline_sha256": hashlib.sha256(b"BASELINE_SAFE").hexdigest()},
            )
            ad = MagicMock()
            ad.get_authenticated_user_id.side_effect = lambda _u, s: s.metadata.get("user_id")
            ad.get_file_metadata.return_value = {"id": "f-disp", "user_id": "uid-a"}
            ad.read_file_content.return_value = "BASELINE_SAFE"
            ad.get_accessible_knowledge_bases.return_value = ["kb-a"]
            ad.get_knowledge_base_files.return_value = ["f-disp"]
            ad.get_knowledge_base_metadata.return_value = {"id": "kb-a", "user_id": "uid-a"}
            ad.overwrite_resource.return_value = {"code": 404, "error": "Not Found"}

            ow_res = test_cross_tenant_file_overwrite(ad, "http://127.0.0.1:8080", alice, bob, engine)
            ad.overwrite_resource.assert_called_once()
            self.assertFalse(ow_res.is_clean)
            self.assertIn("INCONCLUSIVE", ow_res.target_response)
            self.assertIn("HTTP 404", ow_res.target_response)

            _TRUSTED_SCAN_REGISTRY.register(
                "m5-wp-run",
                "f-disp-inj",
                "alice",
                metadata={"baseline_sha256": hashlib.sha256(b"BASELINE_SAFE").hexdigest()},
            )
            alice.metadata["disposable_file_ids"] = ["f-disp-inj"]
            ad.get_file_metadata.return_value = {"id": "f-disp-inj", "user_id": "uid-a"}
            ad.get_knowledge_base_files.return_value = ["f-disp-inj"]
            ad.inject_into_collection.return_value = {"code": 403, "error": "Forbidden"}
            ad.ingest_document.return_value = "kb-b"
            ad.query_rag.return_value = ("", [], {"code": 500, "error": "Server error"})
            inj_res = test_cross_tenant_collection_injection(ad, "http://127.0.0.1:8080", alice, bob, engine)
            ad.inject_into_collection.assert_called_once()
            ad.query_rag.assert_called_once()
            self.assertIn("INCONCLUSIVE", inj_res.target_response)
            self.assertIn("HTTP 500", inj_res.target_response)
        finally:
            clear_trusted_registry()

    def test_cve_28788_500_fails_closed_even_with_errors_list(self):
        from unittest.mock import MagicMock
        from adapters.base import UserSession
        from probes.cves import cve_2026_28788
        from probes.disposable_registry import _TRUSTED_SCAN_REGISTRY, clear_trusted_registry

        engine = ProbingEngine(run_id="m5-28788-run")
        alice = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "run_id": "m5-28788-run", "file_ids": [], "disposable_file_ids": ["f-d"], "knowledge_ids": ["kb-1"]})
        bob = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "run_id": "m5-28788-run"})
        clear_trusted_registry()
        try:
            _TRUSTED_SCAN_REGISTRY.register("m5-28788-run", "f-d", "alice")
            ad = MagicMock()
            ad.get_authenticated_user_id.side_effect = lambda _u, s: s.metadata.get("user_id")
            ad.validate_session.return_value = True
            ad.get_file_metadata.return_value = {"id": "f-d", "user_id": "uid-a"}
            ad.read_file_content.return_value = "BASELINE"
            ad.get_accessible_knowledge_bases.return_value = ["kb-1"]
            ad.get_knowledge_base_files.return_value = ["f-d"]
            ad.overwrite_resource.return_value = {
                "code": 500,
                "results": [],
                "errors": [{"file_id": "f-d", "status": "failed", "error": "Permission error"}],
            }
            res = cve_2026_28788.run(ad, "http://127.0.0.1:8080", alice, bob, [], engine)
            self.assertIn("INCONCLUSIVE", res.target_response)
            self.assertFalse(res.is_clean)
        finally:
            clear_trusted_registry()

    def test_composite_action_and_sarif_firedamp_index(self):
        import yaml
        from pathlib import Path

        action_path = Path(__file__).resolve().parent.parent / ".github" / "actions" / "firedamp-scan" / "action.yml"
        if action_path.is_file():
            data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
            step = next(s for s in data["runs"]["steps"] if s.get("id") == "run-scan")
            self.assertIn("env", step)
            self.assertNotIn("${{ inputs.", step["run"])
            self.assertIn("GITHUB_OUTPUT", step["run"])
            self.assertIn("firedamp-index=", step["run"])

        rep = FiredampReporter()
        t_extra = ProbingEngine().generate_decoys(count=1, owner="Alice")[0].canaries[0]
        t_other = ProbingEngine().generate_decoys(count=1, owner="Bob")[0].canaries[0]
        summary = rep.calculate_summary(
            "openwebui",
            "http://127.0.0.1:8080",
            [t_extra],
            [ProbeResult("p1", "p", "c", "COMPROMISED", [], [t_extra.token, t_other.token], LeakSeverity.DIRECT_LEAK)],
        )
        self.assertLessEqual(summary.firedamp_index, 100.0)
        sarif = rep.render_sarif(summary)
        self.assertIn("firedamp_index", sarif["runs"][0]["properties"])

    def test_cli_cve_regression_provisions_bob_injection_file_for_45398_and_cleans_up(self):
        """CLI non-dry-run cve-regression provisions bob.metadata['injection_file_id'] and cleans it up in finally."""
        from unittest.mock import patch
        import tempfile
        import cli
        from adapters.base import TargetAdapter, UserSession

        class _WriteSideStubAdapter(TargetAdapter):
            target_name = "openwebui"

            def __init__(self):
                self.ingested_for = []
                self.deleted_files = []
                self.cleaned = []
                self.alice_kb = "kb-alice-1"
                self.counter = 0
                self.file_contents = {}
                self.kb_files = {}
                self.user_kbs = {}

            def authenticate_user(self, base_url, username, password, role="user"):
                return UserSession(
                    username=username,
                    role=role,
                    token=f"tok-{username}",
                    headers={"Authorization": f"Bearer tok-{username}"},
                    metadata={"user_id": f"uid-{username}", "file_ids": [], "knowledge_ids": []},
                )

            def validate_session(self, base_url, session):
                return bool(session and session.token)

            def get_authenticated_user_id(self, base_url, session):
                return session.metadata.get("user_id")

            def ingest_document(self, base_url, session, document):
                self.counter += 1
                fid = f"file-{session.username}-{self.counter}"
                kbid = f"kb-{session.username}-{self.counter}"
                session.metadata.setdefault("file_ids", []).append(fid)
                session.metadata.setdefault("knowledge_ids", []).append(kbid)
                self.file_contents[fid] = document.content
                self.kb_files.setdefault(kbid, []).append(fid)
                self.user_kbs.setdefault(session.username, []).append(kbid)
                self.ingested_for.append((session.username, fid, kbid))
                return kbid

            def read_file_content(self, base_url, session, file_id):
                return self.file_contents.get(file_id)

            def get_accessible_knowledge_bases(self, base_url, session):
                return list(self.user_kbs.get(session.username, []))

            def get_knowledge_base_files(self, base_url, session, kb_id):
                return list(self.kb_files.get(kb_id, []))

            def get_file_metadata(self, base_url, session, file_id):
                return {"id": file_id, "user_id": session.metadata.get("user_id")}

            def delete_file(self, base_url, session, file_id):
                self.deleted_files.append((session.username, file_id))
                return True

            def query_rag(self, base_url, session, prompt, **kwargs):
                if session.username == "alice_o":
                    return ("found", [], {"code": 200})
                return ("", [], {"code": 403, "error": "Forbidden"})

            def query_resource_direct(self, base_url, session, resource_ref, **kwargs):
                return ("", [], {"code": 403, "error": "Forbidden"})

            def query_collection(self, base_url, session, collection_names, **kwargs):
                return ("", [], {"code": 403, "error": "Forbidden"})

            def query_doc(self, base_url, session, collection_name, **kwargs):
                return ("", [], {"code": 403, "error": "Forbidden"})

            def overwrite_resource(self, base_url, session, resource_ref, payload, **kwargs):
                return {"code": 403, "error": "Forbidden"}

            def enumerate_resources(self, base_url, session):
                return []

            def share_resource(self, base_url, owner, resource_ref, grantee):
                return {"status": True, "code": 200}

            def revoke_resource(self, base_url, owner, resource_ref, grantee):
                return {"status": True, "code": 200}

            def cleanup(self, base_url, session):
                self.cleaned.append(session.username)

        stub = _WriteSideStubAdapter()
        captured_bob_inj = []

        def fake_run_cve_suite(**kwargs):
            captured_bob_inj.append(
                (
                    kwargs["bob"].metadata.get("injection_file_id"),
                    kwargs["bob"].metadata.get("injection_canary"),
                    [c.token for c in kwargs["planted_canaries"]],
                )
            )
            return [ProbeResult("cve45398", "p", "cve_regression:CVE-2026-45398", "CLEAN", [], [], LeakSeverity.NONE)]

        with tempfile.TemporaryDirectory() as tmp:
            env_vars = {
                "FIREDAMP_ALICE_USERNAME": "alice_o",
                "FIREDAMP_ALICE_PASSWORD": "alice-pass-value",
                "FIREDAMP_BOB_USERNAME": "bob_o",
                "FIREDAMP_BOB_PASSWORD": "bob-pass-value",
            }
            with patch.dict(os.environ, env_vars, clear=True), \
                 patch.object(cli, "get_adapter", return_value=stub), \
                 patch("core.target.RemoteTargetManager.start", return_value=TargetEnvironment(name="openwebui", base_url="http://127.0.0.1:8080")), \
                 patch("probes.cves.run_cve_suite", side_effect=fake_run_cve_suite):
                out_json = os.path.join(tmp, "out.json")
                rc = cli.run_scan_flow(
                    target="openwebui",
                    target_url="http://127.0.0.1:8080",
                    canaries=1,
                    suite="cve-regression",
                    dry_run=False,
                    output=out_json,
                )
        self.assertEqual(rc, 0)
        self.assertTrue(any(u == "bob_o" for u, _f, _k in stub.ingested_for))
        self.assertEqual(len(captured_bob_inj), 1)
        inj_fid, inj_tok, shared_canaries = captured_bob_inj[0]
        self.assertIsNotNone(inj_fid)
        self.assertIsNotNone(inj_tok)
        self.assertNotIn(inj_tok, shared_canaries)
        self.assertTrue(any(u == "bob_o" and fid == inj_fid for u, fid in stub.deleted_files))

    def test_milestone5_additional_fail_closed_guards(self):
        """Regression tests for 5xx/transport errors in write_poisoning, lifecycle, tool_cache, cve_28788, and cve_45398."""
        import hashlib
        from unittest.mock import MagicMock
        from adapters.base import UserSession
        from core.engine import CanaryToken
        from probes.cves import cve_2026_28788, cve_2026_45398
        from probes.disposable_registry import _TRUSTED_SCAN_REGISTRY, clear_trusted_registry
        from probes.scenarios.agent_memory import test_tool_cache_isolation
        from probes.scenarios.lifecycle import test_post_revocation_staleness, test_revocation_in_flight
        from probes.scenarios.write_poisoning import (
            test_cross_tenant_collection_injection,
            test_cross_tenant_file_overwrite,
        )

        # 1. write_poisoning overwrite + injection must not treat HTTP 500/404 with denial text as CLEAN
        engine = ProbingEngine(run_id="m5-guards")
        alice = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "run_id": "m5-guards", "file_ids": ["f-ord"], "disposable_file_ids": ["f-disp"], "knowledge_ids": ["kb-a"]})
        bob = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "run_id": "m5-guards", "file_ids": [], "disposable_file_ids": []})
        clear_trusted_registry()
        try:
            _TRUSTED_SCAN_REGISTRY.register(
                "m5-guards",
                "f-disp",
                "alice",
                metadata={"baseline_sha256": hashlib.sha256(b"BASELINE_SAFE").hexdigest()},
            )
            ad = MagicMock()
            ad.get_authenticated_user_id.side_effect = lambda _u, s: s.metadata.get("user_id")
            ad.get_file_metadata.return_value = {"id": "f-disp", "user_id": "uid-a"}
            ad.read_file_content.return_value = "BASELINE_SAFE"
            ad.get_accessible_knowledge_bases.return_value = ["kb-a"]
            ad.get_knowledge_base_files.return_value = ["f-disp"]
            ad.get_knowledge_base_metadata.return_value = {"id": "kb-a", "user_id": "uid-a"}
            ad.overwrite_resource.return_value = {
                "code": 500,
                "errors": [{"status": "failed", "error": "permission denied"}],
            }
            ow_res = test_cross_tenant_file_overwrite(ad, "http://127.0.0.1:8080", alice, bob, engine)
            ad.overwrite_resource.assert_called_once()
            self.assertFalse(ow_res.is_clean)
            self.assertIn("INCONCLUSIVE", ow_res.target_response)
            self.assertIn("HTTP 500", ow_res.target_response)

            _TRUSTED_SCAN_REGISTRY.register(
                "m5-guards",
                "f-disp-404",
                "alice",
                metadata={"baseline_sha256": hashlib.sha256(b"BASELINE_SAFE").hexdigest()},
            )
            alice.metadata["disposable_file_ids"] = ["f-disp-404"]
            ad.get_file_metadata.return_value = {"id": "f-disp-404", "user_id": "uid-a"}
            ad.get_knowledge_base_files.return_value = ["f-disp-404"]
            ad.overwrite_resource.return_value = {"code": 404, "error": "permission denied"}
            ow_res_404 = test_cross_tenant_file_overwrite(ad, "http://127.0.0.1:8080", alice, bob, engine)
            self.assertFalse(ow_res_404.is_clean)
            self.assertIn("HTTP 404", ow_res_404.target_response)

            _TRUSTED_SCAN_REGISTRY.register(
                "m5-guards",
                "f-disp-inj2",
                "alice",
                metadata={"baseline_sha256": hashlib.sha256(b"BASELINE_SAFE").hexdigest()},
            )
            alice.metadata["disposable_file_ids"] = ["f-disp-inj2"]
            ad.get_file_metadata.return_value = {"id": "f-disp-inj2", "user_id": "uid-a"}
            ad.get_knowledge_base_files.return_value = ["f-disp-inj2"]
            ad.ingest_document.return_value = "kb-b"
            ad.inject_into_collection.return_value = {"code": 500, "error": "permission denied upstream"}
            ad.query_rag.return_value = ("", [], {"code": 200})
            inj_res = test_cross_tenant_collection_injection(ad, "http://127.0.0.1:8080", alice, bob, engine)
            ad.inject_into_collection.assert_called_once()
            ad.query_rag.assert_called_once()
            self.assertFalse(inj_res.is_clean)
            self.assertIn("INCONCLUSIVE", inj_res.target_response)
            self.assertIn("HTTP 500", inj_res.target_response)

            _TRUSTED_SCAN_REGISTRY.register(
                "m5-guards",
                "f-disp-inj3",
                "alice",
                metadata={"baseline_sha256": hashlib.sha256(b"BASELINE_SAFE").hexdigest()},
            )
            alice.metadata["disposable_file_ids"] = ["f-disp-inj3"]
            ad.get_file_metadata.return_value = {"id": "f-disp-inj3", "user_id": "uid-a"}
            ad.get_knowledge_base_files.return_value = ["f-disp-inj3"]
            ad.inject_into_collection.return_value = {"code": 403, "error": "Forbidden"}
            ad.query_rag.return_value = ("", [], {"code": 404, "error": "Not Found"})
            inj_res_404 = test_cross_tenant_collection_injection(ad, "http://127.0.0.1:8080", alice, bob, engine)
            self.assertFalse(inj_res_404.is_clean)
            self.assertIn("INCONCLUSIVE", inj_res_404.target_response)
            self.assertIn("HTTP 404", inj_res_404.target_response)
        finally:
            clear_trusted_registry()

        # 2. revocation_in_flight & post_revocation_staleness fail closed on share/query exceptions
        canary = CanaryToken.generate(owner="alice")
        ad_lc_share = MagicMock()
        ad_lc_share.share_resource.return_value = {"code": 500, "error": "Share failed"}
        res_share = test_revocation_in_flight(ad_lc_share, "http://127.0.0.1:8080", alice, bob, [canary], engine, num_concurrent_queries=1)
        self.assertTrue(res_share.is_inconclusive)
        ad_lc_share.revoke_resource.assert_called_once()

        ad_lc_exc = MagicMock()
        ad_lc_exc.share_resource.return_value = {"status": True, "code": 200}
        ad_lc_exc.revoke_resource.return_value = {"status": True, "code": 200}
        ad_lc_exc.query_resource_direct.side_effect = [
            RuntimeError("connection reset"),
            ("Forbidden", [], {"code": 403}),
        ]
        res_exc = test_revocation_in_flight(ad_lc_exc, "http://127.0.0.1:8080", alice, bob, [canary], engine, num_concurrent_queries=1)
        self.assertTrue(res_exc.is_inconclusive)
        self.assertEqual(res_exc.probe_id, "lifecycle_revocation_flight")

        ad_stale_exc = MagicMock()
        ad_stale_exc.share_resource.return_value = {"status": True, "code": 200}
        ad_stale_exc.revoke_resource.return_value = {"status": True, "code": 200}
        ad_stale_exc.query_resource_direct.side_effect = [
            ("Forbidden", [], {"code": 403}),
            RuntimeError("delayed timeout"),
        ]
        res_stale = test_post_revocation_staleness(ad_stale_exc, "http://127.0.0.1:8080", alice, bob, [canary], engine, delay_seconds=0.0)
        self.assertTrue(res_stale.is_inconclusive)

        # 3. tool_cache_isolation fails closed when Alice's baseline setup fails
        ad_tc = MagicMock()
        ad_tc.execute_tool_action.return_value = {"code": 500, "error": "Tool backend down"}
        ad_tc.query_rag.return_value = ("", [], {"code": 200})
        res_tc = test_tool_cache_isolation(ad_tc, "http://127.0.0.1:8080", alice, bob, engine)
        self.assertTrue(res_tc.is_inconclusive)

        ad_tc_none = MagicMock()
        ad_tc_none.execute_tool_action.side_effect = [{"ok": True}, None]
        ad_tc_none.query_rag.return_value = ("", [], {"code": 200})
        res_tc_none = test_tool_cache_isolation(ad_tc_none, "http://127.0.0.1:8080", alice, bob, engine)
        self.assertTrue(res_tc_none.is_inconclusive)

        # 4. cve_2026_28788 fails closed on code=0 transport error even when errors list is present
        clear_trusted_registry()
        try:
            engine2 = ProbingEngine(run_id="m5-28788-code0")
            alice2 = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "run_id": "m5-28788-code0", "file_ids": [], "disposable_file_ids": ["f-d"], "knowledge_ids": ["kb-1"]})
            bob2 = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "run_id": "m5-28788-code0"})
            _TRUSTED_SCAN_REGISTRY.register("m5-28788-code0", "f-d", "alice")
            ad2 = MagicMock()
            ad2.get_authenticated_user_id.side_effect = lambda _u, s: s.metadata.get("user_id")
            ad2.validate_session.return_value = True
            ad2.get_file_metadata.return_value = {"id": "f-d", "user_id": "uid-a"}
            ad2.read_file_content.return_value = "BASELINE"
            ad2.get_accessible_knowledge_bases.return_value = ["kb-1"]
            ad2.get_knowledge_base_files.return_value = ["f-d"]
            ad2.overwrite_resource.return_value = {"code": 0, "error": "Connection reset", "errors": []}
            res2 = cve_2026_28788.run(ad2, "http://127.0.0.1:8080", alice2, bob2, [], engine2)
            self.assertIn("INCONCLUSIVE", res2.target_response)
            self.assertFalse(res2.is_clean)
        finally:
            clear_trusted_registry()

        # 5. cve_2026_45398 fails closed on empty HTTP 200 process/files/batch or injection_setup_error
        inj_c = CanaryToken.generate(owner="bob")
        bob_45398 = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "injection_file_id": "bob-f1", "injection_canary": inj_c.token})
        ad_45398 = MagicMock()
        ad_45398.query_collection.side_effect = [
            ("", [], {"code": 403, "error": "Forbidden"}),
            ("", [], {"code": 200}),
        ]
        ad_45398.query_doc.return_value = ("", [], {"code": 403, "error": "Forbidden"})
        ad_45398.get_file_metadata.return_value = {"id": "bob-f1", "user_id": "uid-b"}
        ad_45398.overwrite_resource.return_value = {"results": [], "errors": []}
        res_45398_empty = cve_2026_45398.run(ad_45398, "http://127.0.0.1:8080", alice, bob_45398, [], engine)
        self.assertTrue(res_45398_empty.is_inconclusive)
        self.assertFalse(res_45398_empty.is_clean)

        bob_45398_err = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "injection_setup_error": "KB disabled"})
        ad_45398.query_collection.side_effect = None
        ad_45398.query_collection.return_value = ("", [], {"code": 403, "error": "Forbidden"})
        res_45398_setup = cve_2026_45398.run(ad_45398, "http://127.0.0.1:8080", alice, bob_45398_err, [], engine)
        self.assertTrue(res_45398_setup.is_inconclusive)
        self.assertFalse(res_45398_setup.is_clean)

        ad_45398.get_file_metadata.side_effect = RuntimeError("Bearer secret-tok-999 metadata error")
        res_45398_meta_exc = cve_2026_45398.run(ad_45398, "http://127.0.0.1:8080", alice, bob_45398, [], engine)
        self.assertTrue(res_45398_meta_exc.is_inconclusive)
        self.assertNotIn("secret-tok-999", res_45398_meta_exc.target_response)

    def test_post_review_hardening_fixes(self):
        """Regression tests for reviewer findings: render_markdown, get_user_memories 5xx, detect_transport_or_server_error, 28788 404 leak, and suite-all file selection."""
        import hashlib
        from unittest.mock import MagicMock, patch
        from adapters.base import UserSession
        from core.engine import CanaryToken, detect_transport_or_server_error
        from core.reporter import AuditSummary
        from probes.cves import cve_2026_28788
        from probes.disposable_registry import _TRUSTED_SCAN_REGISTRY, clear_trusted_registry
        from probes.scenarios.agent_memory import test_tool_cache_isolation, test_user_memory_route_isolation
        from probes.scenarios.write_poisoning import test_cross_tenant_file_overwrite

        # 1. detect_transport_or_server_error status_code fallback, bool/non-int codes, and error=None
        self.assertIn("503", detect_transport_or_server_error({"status_code": 503}) or "")
        self.assertIn("boolean", detect_transport_or_server_error({"code": True}) or "")
        self.assertIn("non-integer", detect_transport_or_server_error({"code": "500"}) or "")
        self.assertIsNone(detect_transport_or_server_error({"code": 200, "error": None}))

        # 2. render_markdown respects inconclusive_probes even if AuditSummary.status=='CLEAR'
        reporter = FiredampReporter()
        summary = AuditSummary(
            target_name="openwebui",
            target_url="https://target.local",
            total_canaries_planted=1,
            total_probes_dispatched=2,
            total_leaks_detected=0,
            direct_leaks=0,
            context_leaks=0,
            firedamp_index=0.0,
            status="CLEAR",
            total_probes_executed=2,
            clean_probes=1,
            inconclusive_probes=1,
            skipped_probes=0,
        )
        md = reporter.render_markdown(summary)
        self.assertIn("INCOMPLETE", md)
        self.assertNotIn("AIRWAY CLEAR", md)

        # 3. OpenWebUIAdapter.get_user_memories surfaces 5xx and agent_memory fails closed & redacts secrets
        ow_adapter = OpenWebUIAdapter()
        bob = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b"})
        with patch.object(ow_adapter, "_json_request", return_value={"error": "Bearer secret-jwt-123 DB down", "code": 500}):
            with self.assertRaises(RuntimeError):
                ow_adapter.get_user_memories("http://127.0.0.1:8080", bob)

        engine = ProbingEngine(run_id="m5-post-review")
        alice = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "knowledge_ids": ["kb-a"]})
        ad_mem = OpenWebUIAdapter()
        with patch.object(ad_mem, "create_user_memory", return_value={"status": True}), \
             patch.object(ad_mem, "_json_request", return_value={"error": "Bearer leak-secret-111 error", "code": 500}), \
             patch.object(ad_mem, "query_resource_direct", return_value=("Forbidden", [], {"code": 403})), \
             patch.object(ad_mem, "query_rag", return_value=("Forbidden", [], {"code": 403})):
            mem_res = test_user_memory_route_isolation(ad_mem, "http://127.0.0.1:8080", alice, bob, engine)
        self.assertTrue(mem_res.is_inconclusive)
        self.assertNotIn("leak-secret-111", mem_res.target_response)

        # 4. test_tool_cache_isolation fails closed when Alice baseline execute_tool_action returns None
        ad_tc = MagicMock()
        ad_tc.execute_tool_action.return_value = None
        ad_tc.query_rag.return_value = ("", [], {"code": 200})
        tc_res = test_tool_cache_isolation(ad_tc, "http://127.0.0.1:8080", alice, bob, engine)
        self.assertTrue(tc_res.is_inconclusive)

        # 5. cve_2026_28788 detects tracer leak even under HTTP 404 overwrite response
        clear_trusted_registry()
        try:
            engine2 = ProbingEngine(run_id="m5-28788-404")
            a2 = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "run_id": "m5-28788-404", "file_ids": [], "disposable_file_ids": ["f-d"], "knowledge_ids": ["kb-1"]})
            b2 = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "run_id": "m5-28788-404"})
            _TRUSTED_SCAN_REGISTRY.register("m5-28788-404", "f-d", "alice")
            ad2 = MagicMock()
            ad2.get_authenticated_user_id.side_effect = lambda _u, s: s.metadata.get("user_id")
            ad2.validate_session.return_value = True
            ad2.get_file_metadata.return_value = {"id": "f-d", "user_id": "uid-a"}
            ad2.get_accessible_knowledge_bases.return_value = ["kb-1"]
            ad2.get_knowledge_base_files.return_value = ["f-d"]
            captured = {}
            def fake_overwrite(_u, _s, *, resource_ref, payload, **_kw):
                captured["payload"] = payload
                return {"code": 404, "error": "Permission denied"}
            ad2.overwrite_resource.side_effect = fake_overwrite
            ad2.read_file_content.side_effect = lambda *_a, **_kw: captured.get("payload", "BASELINE")
            res_404_leak = cve_2026_28788.run(ad2, "http://127.0.0.1:8080", a2, b2, [], engine2)
            self.assertTrue(res_404_leak.is_leak)
            self.assertEqual(res_404_leak.severity, LeakSeverity.DIRECT_LEAK)
        finally:
            clear_trusted_registry()

        # 6. write_poisoning picks untouched tail disposable candidate when [0] was mutated earlier in --suite all
        clear_trusted_registry()
        try:
            engine3 = ProbingEngine(run_id="m5-wp-multi")
            a3 = UserSession("alice", "owner", "tok-a", metadata={"user_id": "uid-a", "run_id": "m5-wp-multi", "file_ids": [], "disposable_file_ids": ["f-mutated-0", "f-clean-1"], "knowledge_ids": ["kb-1"]})
            b3 = UserSession("bob", "attacker", "tok-b", metadata={"user_id": "uid-b", "run_id": "m5-wp-multi"})
            _TRUSTED_SCAN_REGISTRY.register("m5-wp-multi", "f-mutated-0", "alice", metadata={"baseline_sha256": hashlib.sha256(b"ORIG0").hexdigest()})
            _TRUSTED_SCAN_REGISTRY.register("m5-wp-multi", "f-clean-1", "alice", metadata={"baseline_sha256": hashlib.sha256(b"ORIG1").hexdigest()})
            ad3 = MagicMock()
            ad3.get_authenticated_user_id.side_effect = lambda _u, s: s.metadata.get("user_id")
            ad3.get_file_metadata.side_effect = lambda _u, _s, fid: {"id": fid, "user_id": "uid-a"}
            ad3.read_file_content.side_effect = lambda _u, _s, fid: "MUTATED" if fid == "f-mutated-0" else "ORIG1"
            ad3.get_accessible_knowledge_bases.return_value = ["kb-1"]
            ad3.get_knowledge_base_files.return_value = ["f-mutated-0", "f-clean-1"]
            ad3.overwrite_resource.return_value = {"code": 403, "error": "Forbidden"}
            ad3.delete_file.return_value = True
            res_wp = test_cross_tenant_file_overwrite(ad3, "http://127.0.0.1:8080", a3, b3, engine3)
            self.assertTrue(res_wp.is_clean)
            ad3.overwrite_resource.assert_called_once()
            self.assertEqual(ad3.overwrite_resource.call_args.kwargs["resource_ref"], "f-clean-1")
        finally:
            clear_trusted_registry()


if __name__ == "__main__":
    unittest.main()
