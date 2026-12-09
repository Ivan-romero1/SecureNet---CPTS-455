import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import evaluation as ev


def curl(version="3", size=8388608, **changes):
    data = dict(http_version=version, http_code=200, size_download=size,
                time_total=2.0, time_starttransfer=0.1)
    data.update(changes)
    return json.dumps(data)


def record(stdout, code=0, stderr="", timeout=False):
    return dict(stdout=stdout, stderr=stderr, exit_code=code, host_timeout=timeout)


class ClassificationTests(unittest.TestCase):
    def test_full_policy_matrix(self):
        denied = {(p, c, t) for p in ev.POLICIES for c in ev.CLIENTS for t in ev.PROTOCOLS
                  if not ev.expected_allowed(p, c, t)}
        self.assertEqual(len(denied), 24)
        self.assertIn(("baseline", "guest-client", "iperf_udp"), denied)
        self.assertNotIn(("block-quic", "management-client", "iperf_udp"), denied)
        self.assertIn(("segmented", "management-client", "http80"), denied)
        self.assertNotIn(("baseline", "it-client", "http80"), denied)

    def test_redirect_control(self):
        output = curl("1.1", 0, http_code=308, redirect_url="https://web.lab/payload.bin")
        self.assertTrue(ev.classify(record(output), "http80", True, 8388608)[1])
        self.assertFalse(ev.classify(record(output), "http80", False, 8388608)[1])
        self.assertFalse(ev.classify(record(curl("1.1")), "http80", True, 8388608)[1])

    def test_http3_success_and_fallback(self):
        result = ev.classify(record(curl()), "http3", True, 8388608)
        self.assertTrue(result[1])
        self.assertEqual(result[2]["application_throughput_Bps"], 4194304)
        for version in ("2", "1.1"):
            self.assertFalse(ev.classify(record(curl(version)), "http3", True, 8388608)[1])

    def test_http2_fallback_and_fixture_error(self):
        for output in (curl("1.1"), curl("2", 1024), curl("2", http_code=404),
                       curl("2", time_total=float("nan")), curl("2", time_starttransfer=3)):
            self.assertFalse(ev.classify(record(output), "http2", True, 8388608)[1])

    def test_network_nonresponse_is_not_allowed_success(self):
        output = json.dumps(dict(http_code=0, size_download=0))
        denied = record(output, 28, "curl: (28) Connection timed out")
        self.assertTrue(ev.classify(denied, "http3", False, 8388608)[1])
        self.assertFalse(ev.classify(denied, "http3", True, 8388608)[1])
        self.assertEqual(ev.classify(denied, "http3", False, 8388608)[0], "network_nonresponse")

    def test_partial_download_timeout_not_denial(self):
        partial = record(curl(size=20), 28, "curl: (28) Operation timed out")
        self.assertFalse(ev.classify(partial, "http3", False, 8388608)[1])

    def test_connected_application_stall_is_not_firewall_denial(self):
        for field, value in (("num_connects", 1), ("time_connect", 0.001),
                             ("time_appconnect", 0.002)):
            output = json.dumps(dict(http_code=0, size_download=0, **{field: value}))
            stalled = record(output, 28, "curl: (28) Operation timed out")
            with self.subTest(field=field):
                self.assertFalse(ev.classify(stalled, "http3", False, 8388608)[1])

    def test_exec_errors_host_deadline_and_unexpected_success_fail(self):
        for bad in (record("", 127, "curl not found"), record("", 2, "unsupported"),
                    record("", 28, "docker timeout"), record("", None, timeout=True),
                    record(curl())):
            self.assertFalse(ev.classify(bad, "http3", False, 8388608)[1])

    def test_iperf_denial_requires_connect_error(self):
        blocked = record(json.dumps({"error": "unable to connect to server: Connection timed out"}), 1)
        busy = record(json.dumps({"error": "the server is busy running a test"}), 1)
        self.assertTrue(ev.classify(blocked, "iperf_udp", False, 8388608)[1])
        self.assertFalse(ev.classify(busy, "iperf_udp", False, 8388608)[1])

    def test_udp_receiver_not_sender(self):
        output = json.dumps({"end": {
            "sum_sent": dict(bits_per_second=10e6, jitter_ms=0, lost_percent=0),
            "sum_received": dict(bits_per_second=9e6, jitter_ms=1.5, lost_packets=10,
                                 packets=100, lost_percent=10)}})
        result = ev.parse_iperf(output, udp=True)
        self.assertEqual(result["udp_receiver_bps"], 9e6)
        self.assertEqual(result["udp_loss_percent"], 10)
        self.assertEqual(result["udp_jitter_ms"], 1.5)
        with self.assertRaises(ValueError):
            ev.parse_iperf(json.dumps({"end": {"sum": {"bits_per_second": 10e6}}}), udp=True)

    def test_tcp_separate_sender_receiver(self):
        output = json.dumps({"end": {"sum_sent": {"bits_per_second": 20e6, "retransmits": 3},
                                     "sum_received": {"bits_per_second": 19e6}}})
        self.assertEqual(ev.parse_iperf(output)["tcp_receiver_bps"], 19e6)
        self.assertEqual(ev.parse_iperf(output)["tcp_retransmits"], 3)

    def test_finally_restores_after_preflight_failure(self):
        args = type("Args", (), {})()
        args.capture_helper = None
        with tempfile.TemporaryDirectory() as temp, patch.object(ev.lab, "ARTIFACTS", Path(temp)), \
                patch.object(ev.Recorder, "command", side_effect=RuntimeError("preflight")), \
                patch.object(ev.Recorder, "policy") as policy:
            with self.assertRaisesRegex(RuntimeError, "preflight"):
                ev.evaluate(args)
            policy.assert_called_once_with("segmented")
            summary = json.loads(next(Path(temp).glob("*/results.json")).read_text())
            self.assertFalse(summary["passed"])


if __name__ == "__main__":
    unittest.main()
