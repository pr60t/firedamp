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
from core.target import RemoteTargetManager, validate_target_url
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


if __name__ == "__main__":
    unittest.main()
