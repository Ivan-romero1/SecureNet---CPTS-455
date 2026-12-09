"""Offline regression checks; no Docker commands or lab traffic."""
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import demo


def curl(code=28, **changes):
    data = dict(http_code=0, size_download=0, num_connects=0,
                time_connect=0, time_appconnect=0, http_version="0")
    data.update(changes)
    return subprocess.CompletedProcess([], code, json.dumps(data), f"curl: ({code}) timeout")


class DemoTests(unittest.TestCase):
    def test_denial_requires_no_connection_or_partial_response(self):
        self.assertTrue(demo.curl_passed(curl(), False, "3")[0])
        for field, value in (("http_code", 200), ("size_download", 1),
                             ("num_connects", 1), ("time_connect", 0.01),
                             ("time_appconnect", 0.01), ("time_connect", None)):
            with self.subTest(field=field):
                self.assertFalse(demo.curl_passed(curl(**{field: value}), False, "3")[0])
        self.assertFalse(demo.curl_passed(curl(code=2), False, "3")[0])
        self.assertFalse(demo.curl_passed(curl(), True, "3")[0])
        missing = curl()
        missing.stdout = '{"http_code":0,"size_download":0}'
        self.assertFalse(demo.curl_passed(missing, False, "3")[0])

    def test_exact_allowed_version(self):
        self.assertTrue(demo.curl_passed(curl(0, http_code=200, http_version="3"), True, "3")[0])
        self.assertFalse(demo.curl_passed(curl(0, http_code=200, http_version="2"), True, "3")[0])

    def test_allow_counter_selection(self):
        rules = (
            "[500:9999] -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
            "[9:90] -A FORWARD -i eth0 -s 10.10.10.0/24 -d 10.10.20.0/24 -j ACCEPT\n"
            "[3:30] -A FORWARD -i eth0 -s 10.10.10.0/24 -d 10.10.20.10/32 "
            "-p tcp -m tcp --dport 443 -j ACCEPT\n"
            "[8:80] -A FORWARD -i eth1 -s 10.10.30.0/24 -d 10.10.20.10/32 "
            "-p udp -m udp --dport 443 -j ACCEPT\n"
        )
        self.assertEqual(demo.allowed_packets(rules, "baseline", "it-client", "udp"), 9)
        self.assertEqual(demo.allowed_packets(rules, "segmented", "it-client", "tcp"), 3)
        self.assertEqual(demo.allowed_packets(rules, "segmented", "management-client", "udp"), 8)
        with self.assertRaises(RuntimeError):
            demo.allowed_packets(rules, "segmented", "it-client", "udp")

    def test_allowed_requires_counter_increment_and_assigns_port(self):
        rules = ("[3:30] -A FORWARD -i eth0 -s 10.10.10.0/24 -d 10.10.20.10/32 "
                 "-p tcp -m tcp --dport 443 -j ACCEPT\n")
        result = curl(0, http_code=200, http_version="1.1")
        with tempfile.TemporaryDirectory() as directory:
            for delta in (0, 1):
                rows = []
                with patch.object(demo, "firewall", side_effect=[
                    rules, rules.replace("[3:30]", f"[{3 + delta}:40]")
                ]), patch.object(demo.lab, "exec_in", return_value=result) as command:
                    if delta:
                        demo.probe(pathlib.Path(directory), rows, "segmented", "it-client", "1.1", 45000)
                    else:
                        with self.assertRaises(RuntimeError):
                            demo.probe(pathlib.Path(directory), rows, "segmented", "it-client", "1.1", 45000)
                    args = command.call_args.args
                    self.assertEqual(args[args.index("--local-port") + 1], "45000")
                    self.assertEqual(rows[0]["passed"], bool(delta))

    def test_per_flow_direction_protocol_and_tuple(self):
        row = dict(source_ip="10.10.10.10", source_port=45000,
                   remote_ip="10.10.20.10", remote_port=443, protocol="tcp", expected="allow")
        ingress = "? In IP 10.10.10.10.45000 > 10.10.20.10.443: Flags [S]\n"
        egress = ingress.replace("In IP", "Out IP")
        response = "? In IP 10.10.20.10.443 > 10.10.10.10.45000: Flags [S.]\n"
        packets = ingress + egress + response + response.replace("In IP", "Out IP")
        self.assertTrue(demo.flow_verified(packets, row))
        self.assertFalse(demo.flow_verified(ingress, row))
        self.assertFalse(demo.flow_verified(packets.replace("45000", "45001"), row))
        self.assertFalse(demo.flow_verified(packets.replace("Flags", "UDP"), row))
        row["expected"] = "deny"
        self.assertTrue(demo.flow_verified(ingress, row))
        self.assertFalse(demo.flow_verified(ingress + egress, row))
        self.assertFalse(demo.flow_verified(ingress + response, row))
        self.assertFalse(demo.flow_verified("", row))
        row["protocol"] = "udp"
        self.assertTrue(demo.flow_verified(ingress.replace("Flags [S]", "UDP, length 1200"), row))

    def test_capture_requires_zero_kernel_drops_and_packets(self):
        state = dict(Running=False, ExitCode=0)
        self.assertTrue(demo.capture_clean("10 packets captured\n0 packets dropped by kernel\n", state))
        for text in ("0 packets captured\n0 packets dropped by kernel\n",
                     "10 packets captured\n1 packet dropped by kernel\n",
                     "10 packets captured\n"):
            self.assertFalse(demo.capture_clean(text, state))
        self.assertFalse(demo.capture_clean("10 packets captured\n0 packets dropped by kernel\n",
                                           dict(Running=False, ExitCode=137)))


if __name__ == "__main__":
    unittest.main()
