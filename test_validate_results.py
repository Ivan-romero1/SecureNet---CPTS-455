import csv
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import evaluation as ev
import validate_results as validator


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        config = dict(allowed_trials=1, denied_trials=1, fixture_bytes=8388608,
                      fixture_path="/payload.bin", http_timeout=15, iperf_seconds=5,
                      udp_bitrate="10M", capture_helper=None)
        self.write("metadata.json", dict(configuration=config, policies=ev.POLICIES,
                                        clients=ev.CLIENTS, protocols=ev.PROTOCOLS))
        self.rows = []
        for policy in ev.POLICIES:
            for client in ev.CLIENTS:
                for protocol in ev.PROTOCOLS:
                    allowed = ev.expected_allowed(policy, client, protocol)
                    name = f"{len(self.rows) + 1:04d}-{policy}-{client}-{protocol}-1.json"
                    code, stderr = 0, ""
                    if not allowed:
                        if protocol in ev.HTTP_PROTOCOLS:
                            data = dict(http_code=0, size_download=0, num_connects=0,
                                        time_connect=0, time_appconnect=0)
                            code, stderr = 28, "curl: (28) Connection timed out"
                        else:
                            data = {"error": "unable to connect to server: Connection timed out"}
                            code = 1
                    elif protocol in ev.HTTP_PROTOCOLS:
                        data = dict(http_version=ev.HTTP_VERSIONS.get(protocol, "1.1"),
                                    http_code=308 if protocol == "http80" else 200,
                                    size_download=8388608, time_total=2.0,
                                    time_starttransfer=0.1, redirect_url="https://web.lab/payload.bin")
                    else:
                        data = {"end": {
                            "sum_sent": {"bits_per_second": 10000000, "retransmits": 0},
                            "sum_received": {"bits_per_second": 9900000, "jitter_ms": 0.1,
                                             "lost_packets": 1, "packets": 100, "lost_percent": 1}}}
                    command, endpoint = ev.command_for(protocol, SimpleNamespace(**config))
                    raw = dict(timestamp_utc="2026-12-09T00:00:00+00:00",
                               finished_utc="2026-12-09T00:00:02+00:00", wall_time_s=2.1,
                               command=["docker", "compose", "-f", "compose.yaml", "exec", "-T",
                                        client, *command], exit_code=code, stdout=json.dumps(data),
                               stderr=stderr, host_timeout=False, raw_log=name)
                    self.write(name, raw)
                    outcome, passed, metrics, error = ev.classify(raw, protocol, allowed, 8388608)
                    row = {key: raw[key] for key in validator.RAW_FIELDS}
                    row.update(policy=policy, source=client, protocol=protocol, trial=1,
                               trial_count=1, expected="allow" if allowed else "deny",
                               outcome=outcome, passed=passed, endpoint=endpoint, error=error, **metrics)
                    self.rows.append(row)
        self.save_results()

    def write(self, name, data):
        (self.root / name).write_text(json.dumps(data))

    def save_results(self):
        self.write("results.json", dict(results=self.rows, passed=True, failures=[],
                                       completed_trials=len(self.rows), finished_utc="2026-12-09"))
        with (self.root / "results.csv").open("w", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=ev.FIELDS)
            writer.writeheader()
            writer.writerows(self.rows)

    def test_complete_matrix_passes_and_bytes_preserved(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        result = validator.validate(self.root)
        self.assertTrue(result["passed"], result["errors"])
        self.assertEqual(result["expected_trial_count"], 54)
        self.assertEqual(result["reclassified_count"], 54)
        self.assertEqual(result["raw_count"], 54)
        self.assertEqual(result["csv_sha256"], hashlib.sha256(before["results.csv"]).hexdigest())
        for name, content in before.items():
            self.assertEqual((self.root / name).read_bytes(), content)

    def test_missing_trial_even_when_json_and_csv_agree(self):
        self.rows.pop()
        self.save_results()
        result = validator.validate(self.root)
        self.assertFalse(result["passed"])
        self.assertTrue(any("missing trial" in error for error in result["errors"]))
        self.assertTrue(any("unreferenced raw trial" in error for error in result["errors"]))

    def test_duplicate_trial_not_masked_by_total_count(self):
        self.rows[-1] = self.rows[0].copy()
        self.save_results()
        result = validator.validate(self.root)
        self.assertFalse(result["passed"])
        self.assertTrue(any("duplicate trial" in error for error in result["errors"]))

    def test_csv_disagreement(self):
        path = self.root / "results.csv"
        path.write_bytes(path.read_bytes().replace(b"allowed", b"tampered", 1))
        self.assertFalse(validator.validate(self.root)["passed"])

    def test_connected_stall_rejected_by_current_classifier(self):
        row = next(row for row in self.rows if row["expected"] == "deny"
                   and row["protocol"] == "http3")
        raw = json.loads((self.root / row["raw_log"]).read_text())
        data = json.loads(raw["stdout"])
        data["num_connects"] = 1
        raw["stdout"] = json.dumps(data)
        self.write(row["raw_log"], raw)
        result = validator.validate(self.root)
        self.assertFalse(result["passed"])
        self.assertEqual(result["failed_records"][0]["outcome"], "tool_error")

    def test_allowed_http3_fallback_rejected(self):
        row = next(row for row in self.rows if row["expected"] == "allow"
                   and row["protocol"] == "http3")
        raw = json.loads((self.root / row["raw_log"]).read_text())
        data = json.loads(raw["stdout"])
        data["http_version"] = "2"
        raw["stdout"] = json.dumps(data)
        self.write(row["raw_log"], raw)
        self.assertFalse(validator.validate(self.root)["passed"])

    def test_partial_run_writes_failed_validation(self):
        (self.root / "results.json").unlink()
        result = validator.validate(self.root)
        self.assertFalse(result["passed"])
        self.assertTrue((self.root / "validation.json").exists())

    def test_numerical_metric_tolerance_and_corruption(self):
        self.rows[0]["total_s"] += 1e-11
        self.save_results()
        self.assertTrue(validator.validate(self.root)["passed"])
        self.rows[0]["total_s"] += 1
        self.save_results()
        self.assertFalse(validator.validate(self.root)["passed"])


if __name__ == "__main__":
    unittest.main()
