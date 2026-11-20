"""Portable unit tests for the lab CLI's subprocess and probe classification."""
import unittest
from types import SimpleNamespace
from unittest import mock

import lab


def result(code=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)


class RunTests(unittest.TestCase):
    @mock.patch.object(lab.subprocess, "run")
    def test_run_uses_repo_cwd_and_utf8(self, run):
        run.return_value = result()
        lab.run(["tool"], capture=True)
        self.assertEqual(run.call_args.kwargs["cwd"], lab.ROOT)
        self.assertEqual(run.call_args.kwargs["encoding"], "utf-8")
        self.assertEqual(run.call_args.kwargs["errors"], "replace")
        self.assertTrue(run.call_args.kwargs["capture_output"])

    @mock.patch.object(lab.subprocess, "run")
    def test_run_execution_error_is_reported(self, run):
        run.return_value = result(125, stderr="container is not running")
        with self.assertRaisesRegex(RuntimeError, "125"):
            lab.run(["docker", "exec"])




class ProbeTests(unittest.TestCase):

    # ============================================================
    # 1. CONNECTIVITY AND NETWORK DENIAL TESTS
    # ============================================================

    @mock.patch.object(lab, "exec_in")
    def test_positive_probe_succeeds(self, execute):
        execute.return_value = result()

        self.assertIsNotNone(
            lab.check_ok("it-client", "curl", "https://web.lab")
        )

    @mock.patch.object(lab, "exec_in")
    def test_curl_connect_failure_and_timeout_are_expected_denials(
        self, execute
    ):
        for code in (7, 28):
            execute.return_value = result(
                code,
                stderr=f"curl: ({code}) connection failure"
            )

            lab.check_blocked(
                "guest-client", "curl", "https://web.lab"
            )

    @mock.patch.object(lab, "exec_in")
    def test_iperf_connection_refusal_or_timeout_is_expected_denial(
        self, execute
    ):
        for diagnostic in (
            "unable to connect to server: Connection refused",
            "unable to connect to server: Connection timed out",
        ):
            execute.return_value = result(
                1,
                stderr=diagnostic
            )

            lab.check_blocked(
                "guest-client", "iperf3", "-c", "10.10.20.11"
            )

    @mock.patch.object(lab, "exec_in")
    def test_successful_negative_probe_fails(self, execute):
        execute.return_value = result()

        with self.assertRaisesRegex(
            RuntimeError, "expected a network denial"
        ):
            lab.check_blocked(
                "guest-client", "curl", "https://web.lab"
            )

    @mock.patch.object(lab, "exec_in")
    def test_unavailable_container_and_unrelated_errors_do_not_pass_negative_probe(
        self, execute
    ):
        for failed in (
            result(125, stderr="container is not running"),
            result(22, stderr="curl: (22) HTTP response error"),
            result(1, stderr="permission denied"),
            result(
                1,
                stderr="unable to connect to server: address lookup failed"
            ),
        ):
            execute.return_value = failed

            with self.subTest(failed=failed):
                with self.assertRaisesRegex(
                    RuntimeError, "expected a network denial"
                ):
                    lab.check_blocked(
                        "guest-client", "curl", "https://web.lab"
                    )

    # ============================================================
    # 2. ENDPOINT READINESS AND HTTP/3 TESTS
    # ============================================================

    @mock.patch.object(lab, "exec_in")
    def test_readiness_retries_network_timeout_but_rejects_exec_failure(
        self, execute
    ):
        execute.side_effect = [
            result(7, stderr="curl: (7) Failed to connect"),
            result(),
        ]

        with mock.patch.object(lab.time, "sleep"):
            lab.wait_for_endpoint(
                "it-client",
                ["--resolve", "web.lab:443:10.10.20.10"]
            )

        self.assertEqual(execute.call_count, 2)

        execute.side_effect = None
        execute.return_value = result(
            125,
            stderr="container is not running"
        )

        with self.assertRaisesRegex(
            RuntimeError, "readiness probe failed unexpectedly"
        ):
            lab.wait_for_endpoint("it-client", [])

    def test_http3_requires_negotiated_version_three(self):
        lab.require_http3(
            result(stdout="http_version=3"),
            "it-client"
        )

        with self.assertRaisesRegex(
            RuntimeError, "did not negotiate HTTP/3"
        ):
            lab.require_http3(
                result(stdout="http_version=2"),
                "it-client"
            )

    # ============================================================
    # 3. FIREWALL RULE VERIFICATION TESTS
    # ============================================================

    def test_forward_rule_match_ignores_option_order(self):
        rules = (
            "-A FORWARD -s 10.10.10.0/24 "
            "-d 10.10.20.10/32 "
            "-p tcp -m tcp --dport 443 "
            "-i eth0 -j ACCEPT\n"
        )

        self.assertTrue(
            lab.has_forward_permit(
                rules,
                source="10.10.10.0/24",
                destination="10.10.20.10/32",
                protocol="tcp",
                port=443
            )
        )

        self.assertFalse(
            lab.has_forward_permit(
                rules,
                source="10.10.10.0/24",
                destination="10.10.20.10/32",
                protocol="udp",
                port=443
            )
        )

    def test_negated_anti_spoof_rule_is_not_a_positive_permit(self):
        rules = (
            "-A FORWARD ! -s 10.10.10.0/24 "
            "-d 10.10.20.10/32 "
            "-p tcp -m tcp --dport 443 "
            "-j ACCEPT\n"
        )

        self.assertFalse(
            lab.has_forward_permit(
                rules,
                source="10.10.10.0/24",
                destination="10.10.20.10/32",
                protocol="tcp",
                port=443
            )
        )

    # ------------------------------------------------------------
    # Ivan Romero - Additional Firewall Verification Tests
    # ------------------------------------------------------------

    def test_firewall_rejects_wrong_destination(self):
        """Reject permits targeting an unexpected destination."""

        rules = (
            "-A FORWARD -s 10.10.10.0/24 "
            "-d 10.10.20.99/32 "
            "-p tcp --dport 443 "
            "-j ACCEPT\n"
        )

        self.assertFalse(
            lab.has_forward_permit(
                rules,
                source="10.10.10.0/24",
                destination="10.10.20.10/32",
                protocol="tcp",
                port=443
            )
        )

    def test_firewall_rejects_drop_action(self):
        """Reject DROP rules when checking for an explicit permit."""

        rules = (
            "-A FORWARD -s 10.10.10.0/24 "
            "-d 10.10.20.10/32 "
            "-p tcp --dport 443 "
            "-j DROP\n"
        )

        self.assertFalse(
            lab.has_forward_permit(
                rules,
                source="10.10.10.0/24",
                destination="10.10.20.10/32",
                protocol="tcp",
                port=443
            )
        )



class CliTests(unittest.TestCase):
    @mock.patch.object(lab, "test")
    def test_test_subcommand_dispatches(self, test_command):
        with mock.patch("sys.argv", ["lab.py", "test"]):
            lab.main()
        test_command.assert_called_once_with()

    @mock.patch.object(lab, "wait_for_endpoint", side_effect=RuntimeError("not ready"))
    @mock.patch.object(lab, "exec_in")
    @mock.patch.object(lab, "compose")
    @mock.patch.object(lab, "run")
    def test_functional_test_sets_segmented_before_probes(self, run, compose, execute, wait):
        execute.return_value = result(stdout="curl 8.0.0")
        with self.assertRaisesRegex(RuntimeError, "not ready"):
            lab.test()
        compose.assert_called_once_with(
            "exec", "-T", "router", "/bin/sh", "/scripts/set-policy.sh", "segmented")
        wait.assert_called_once()


if __name__ == "__main__":
    unittest.main()
