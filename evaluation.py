#!/usr/bin/env python3
"""Serial policy evaluation; run only when exclusive use of the lab is available.

python3 evaluation.py --fixture-path /payload.bin
Optional --capture-helper EXEC calls EXEC start|stop POLICY ABS_OUTPUT_DIRECTORY.
The helper must return after starting capture, and stop must flush its pcap.
Network failures are observations, not standalone evidence of firewall causality.
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import pathlib
import re
import subprocess
import sys
import time
import uuid

import lab

POLICIES = ("baseline", "segmented", "block-quic")
CLIENTS = ("it-client", "management-client", "guest-client")
PROTOCOLS = ("http1.1", "http2", "http3", "http80", "iperf_tcp", "iperf_udp")
HTTP_VERSIONS = {"http1.1": "1.1", "http2": "2", "http3": "3"}
HTTP_PROTOCOLS = (*HTTP_VERSIONS, "http80")
FIELDS = (
    "timestamp_utc", "finished_utc", "policy", "source", "protocol", "trial",
    "trial_count", "expected", "outcome", "passed", "endpoint", "exit_code",
    "host_timeout", "wall_time_s", "http_version", "http_code", "size_download_bytes",
    "ttfb_s", "total_s", "application_throughput_Bps", "tcp_sender_bps",
    "tcp_receiver_bps", "tcp_retransmits", "udp_receiver_bps", "udp_jitter_ms",
    "udp_lost_packets", "udp_packets", "udp_loss_percent", "error", "raw_log",
)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def expected_allowed(policy, source, protocol):
    return (source != "guest-client"
            and not (policy == "block-quic" and protocol == "http3")
            and not (policy != "baseline" and protocol == "http80"))


def json_object(text):
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError("tool output is not a JSON object")
    return value


def number(value, name, *, positive=False):
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise ValueError(f"missing/non-numeric {name}")
    if not math.isfinite(value) or value < 0 or (positive and value == 0):
        raise ValueError(f"invalid {name}: {value}")
    return value


def parse_curl(text, version, fixture_bytes):
    data = json_object(text)
    if str(data.get("http_version")) != version:
        raise ValueError(f"protocol mismatch: expected {version}, got {data.get('http_version')}")
    if data.get("http_code") != 200:
        raise ValueError(f"expected HTTP 200, got {data.get('http_code')}")
    size = number(data.get("size_download"), "size_download", positive=True)
    if size != fixture_bytes:
        raise ValueError(f"fixture size mismatch: expected {fixture_bytes}, got {size}")
    total = number(data.get("time_total"), "time_total", positive=True)
    ttfb = number(data.get("time_starttransfer"), "time_starttransfer")
    if ttfb > total:
        raise ValueError("TTFB exceeds total time")
    return {"http_version": version, "http_code": 200, "size_download_bytes": size,
            "ttfb_s": ttfb, "total_s": total, "application_throughput_Bps": size / total}


def parse_iperf(text, udp=False):
    data = json_object(text)
    if data.get("error"):
        raise ValueError(data["error"])
    end = data.get("end", {})
    receiver = end.get("sum_received", {})
    if udp:
        # Older iperf uses per-stream receiver records; never use ambiguous end.sum.
        if not receiver:
            streams = end.get("streams", [])
            if len(streams) == 1:
                receiver = streams[0].get("udp", {})
                if receiver.get("sender") is not False:
                    receiver = {}
        result = {"udp_receiver_bps": number(receiver.get("bits_per_second"), "receiver bps", positive=True),
                  "udp_jitter_ms": number(receiver.get("jitter_ms"), "jitter"),
                  "udp_lost_packets": number(receiver.get("lost_packets"), "lost packets"),
                  "udp_packets": number(receiver.get("packets"), "packets", positive=True),
                  "udp_loss_percent": number(receiver.get("lost_percent"), "loss percent")}
        if result["udp_loss_percent"] > 100 or result["udp_lost_packets"] > result["udp_packets"]:
            raise ValueError("invalid UDP loss")
        return result
    sender = end.get("sum_sent", {})
    return {"tcp_sender_bps": number(sender.get("bits_per_second"), "sender bps", positive=True),
            "tcp_receiver_bps": number(receiver.get("bits_per_second"), "receiver bps", positive=True),
            "tcp_retransmits": number(sender.get("retransmits"), "retransmits")}


def parse_redirect(text):
    data = json_object(text)
    if str(data.get("http_version")) != "1.1" or data.get("http_code") != 308:
        raise ValueError("TCP/80 control must return HTTP/1.1 308")
    if not data.get("redirect_url", "").startswith("https://web.lab/"):
        raise ValueError("TCP/80 control did not redirect to HTTPS web.lab")
    return {"http_version": "1.1", "http_code": 308,
            "ttfb_s": number(data.get("time_starttransfer"), "TTFB"),
            "total_s": number(data.get("time_total"), "total", positive=True)}


def classify(record, protocol, allowed, fixture_bytes):
    """Require a full successful transfer, or narrowly recognizable non-response."""
    metrics = {}
    if record["host_timeout"]:
        return "harness_timeout", False, metrics, "host command deadline exceeded"
    code = record["exit_code"]
    stdout, stderr = record["stdout"], record["stderr"]
    if code == 0:
        try:
            if protocol == "http80":
                metrics = parse_redirect(stdout)
            elif protocol in HTTP_VERSIONS:
                metrics = parse_curl(stdout, HTTP_VERSIONS[protocol], fixture_bytes)
            else:
                metrics = parse_iperf(stdout, protocol == "iperf_udp")
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            return "invalid_measurement", False, metrics, str(error)
        return ("allowed" if allowed else "unexpected_success"), allowed, metrics, ""
    denied = False
    if protocol in HTTP_PROTOCOLS and code in (7, 28):
        try:
            data = json_object(stdout)
            denied = (data.get("http_code") == 0 and data.get("size_download") == 0
                      and all(data.get(field, 0) == 0 for field in
                              ("num_connects", "time_connect", "time_appconnect"))
                      and re.search(rf"curl:\s*\({code}\)", stderr) is not None)
        except ValueError:
            pass
    elif protocol.startswith("iperf") and code == 1:
        try:
            error = json_object(stdout).get("error", "").lower()
            denied = ("unable to connect to server" in error and
                      any(word in error for word in ("timed out", "timeout", "connection refused")))
        except (ValueError, AttributeError):
            pass
    outcome = "network_nonresponse" if denied else "tool_error"
    return outcome, (denied and not allowed), metrics, stderr.strip() or stdout.strip()


class Recorder:
    def __init__(self, directory):
        self.directory = directory
        self.sequence = 0

    def command(self, label, args, timeout=30):
        self.sequence += 1
        path = self.directory / f"{self.sequence:04d}-{label}.json"
        started, clock = now(), time.monotonic()
        try:
            result = subprocess.run(args, cwd=lab.ROOT, text=True, encoding="utf-8",
                                    errors="replace", capture_output=True, timeout=timeout)
            code, out, err, expired = result.returncode, result.stdout, result.stderr, False
        except subprocess.TimeoutExpired as error:
            def text(value):
                return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value or ""
            code, out, err, expired = None, text(error.stdout), text(error.stderr), True
        except OSError as error:
            code, out, err, expired = None, "", str(error), False
        record = {"timestamp_utc": started, "finished_utc": now(), "command": args,
                  "exit_code": code, "stdout": out, "stderr": err, "host_timeout": expired,
                  "wall_time_s": time.monotonic() - clock, "raw_log": path.name}
        path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return record

    def exec(self, label, service, *args, timeout=30):
        return self.command(label, ["docker", "compose", "-f", "compose.yaml",
                                    "exec", "-T", service, *args], timeout)

    def required(self, record):
        if record["exit_code"] != 0 or record["host_timeout"]:
            raise RuntimeError(f"command failed: see {record['raw_log']}")
        return record

    def policy(self, policy):
        self.required(self.exec(f"policy-{policy}", "router", "/bin/sh",
                                "/scripts/set-policy.sh", policy))

    def snapshot(self, policy, phase):
        self.required(self.exec(f"{policy}-{phase}-counters", "router", "iptables-save", "-c"))

    def capture(self, helper, action, policy):
        if helper:
            self.required(self.command(f"{policy}-capture-{action}",
                                       [helper, action, policy, str(self.directory)]))


def command_for(protocol, args):
    if protocol in HTTP_PROTOCOLS:
        flag = "--http3-only" if protocol == "http3" else "--http1.1" if protocol == "http80" else f"--{protocol}"
        port = 80 if protocol == "http80" else 443
        scheme = "http" if protocol == "http80" else "https"
        url = f"{scheme}://web.lab{args.fixture_path}"
        return (["curl", "--disable", "--noproxy", "*", "-kfsS", "--output", "/dev/null",
                 "--write-out", "%{json}", "--resolve", f"web.lab:{port}:10.10.20.10",
                 "--connect-timeout", "3", "--max-time", str(args.http_timeout), flag, url], url)
    command = ["timeout", str(args.iperf_seconds + 10), "iperf3", "-c", "10.10.20.11",
               "-p", "5201", "--connect-timeout", "3000", "-t", str(args.iperf_seconds), "-J"]
    if protocol == "iperf_udp":
        command.extend(["-u", "-b", args.udp_bitrate])
    return command, "10.10.20.11:5201"


def evaluate(args):
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    directory = lab.ARTIFACTS / f"evaluation-{stamp}-{uuid.uuid4().hex[:8]}"
    directory.mkdir(parents=True)
    recorder = Recorder(directory)
    metadata = {"started_utc": now(), "configuration": vars(args), "policies": POLICIES,
                "clients": CLIENTS, "protocols": PROTOCOLS,
                "note": "network_nonresponse is not proof of firewall causality; inspect counter deltas and pcaps",
                "latency": "TTFB and total include fresh connection/TLS; each trial uses a fresh process",
                "application_throughput": "fixture bytes / time_total, bytes/second; no compression requested",
                "udp_note": "iperf UDP uses a TCP control connection; guest denial is a denied TCP control connection, not 100% UDP data loss",
                "http80_note": "redirect control only, no redirect following or application throughput measurement",
                 "capture": "external helper" if args.capture_helper else "not requested"}
    source = pathlib.Path(__file__).read_bytes()
    (directory / "collector-source.py").write_bytes(source)
    metadata["collector_source_sha256"] = hashlib.sha256(source).hexdigest()
    (directory / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    rows, failures = [], []
    print(f"Evidence: {directory}", flush=True)
    try:
        for command in (["docker", "version"], ["docker", "compose", "version"],
                        ["docker", "compose", "-f", "compose.yaml", "images", "--format", "json"],
                        ["docker", "compose", "-f", "compose.yaml", "ps", "--format", "json"]):
            recorder.required(recorder.command("environment", command))
        for service, command in (
                ("web", ("caddy", "version")),
                ("iperf", ("iperf3", "--version")),
                ("router", ("iptables", "--version")),
                ("router", ("uname", "-a"))):
            recorder.required(recorder.exec(f"{service}-version", service, *command))
        for client in CLIENTS:
            version = recorder.required(recorder.exec(f"{client}-curl-version", client, "curl", "--version"))
            features = next((line for line in version["stdout"].splitlines() if line.startswith("Features:")), "")
            if not {"HTTP2", "HTTP3"}.issubset(set(features.split())):
                raise RuntimeError(f"{client} needs compiled-in HTTP2 and HTTP3")
            recorder.required(recorder.exec(f"{client}-iperf-version", client, "iperf3", "--version"))
            recorder.required(recorder.exec(f"{client}-architecture", client, "uname", "-m"))
            recorder.required(recorder.exec(f"{client}-packages", client, "apk", "info", "-v"))
        with (directory / "results.csv").open("w", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=FIELDS)
            writer.writeheader()
            for policy in POLICIES:
                recorder.policy(policy)
                try:
                    recorder.capture(args.capture_helper, "start", policy)
                    recorder.snapshot(policy, "before")
                    for client in CLIENTS:
                        for protocol in PROTOCOLS:
                            allowed = expected_allowed(policy, client, protocol)
                            count = args.allowed_trials if allowed else args.denied_trials
                            command, endpoint = command_for(protocol, args)
                            for trial in range(1, count + 1):
                                record = recorder.exec(f"{policy}-{client}-{protocol}-{trial}", client,
                                                       *command, timeout=max(args.http_timeout + 10,
                                                                             args.iperf_seconds + 20))
                                outcome, passed, metrics, error = classify(record, protocol, allowed, args.fixture_bytes)
                                row = {key: record[key] for key in ("timestamp_utc", "finished_utc", "exit_code",
                                                                   "host_timeout", "wall_time_s", "raw_log")}
                                row.update(policy=policy, source=client, protocol=protocol, trial=trial,
                                           trial_count=count, expected="allow" if allowed else "deny",
                                           endpoint=endpoint, outcome=outcome, passed=passed, error=error, **metrics)
                                writer.writerow(row)
                                output.flush()
                                rows.append(row)
                                if not passed:
                                    failures.append(record["raw_log"])
                                print(f"{policy} {client} {protocol} {trial}/{count}: {outcome}"
                                      f"{'' if passed else ' FAIL'}", flush=True)
                finally:
                    try:
                        recorder.snapshot(policy, "after")
                    finally:
                        recorder.capture(args.capture_helper, "stop", policy)
    except BaseException as error:
        failures.append(f"{type(error).__name__}: {error}")
        raise
    finally:
        try:
            recorder.policy("segmented")
        except BaseException as error:
            failures.append(f"RESTORE FAILED: {error}")
        summary = {"finished_utc": now(), "passed": not failures, "completed_trials": len(rows),
                   "failures": failures, "results": rows}
        (directory / "results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if failures:
        raise RuntimeError(f"{len(failures)} evaluation failure(s); see {directory / 'results.json'}")
    return directory


def positive_int(value):
    value = int(value)
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowed-trials", type=positive_int, default=5)
    parser.add_argument("--denied-trials", type=positive_int, default=3)
    parser.add_argument("--fixture-path", default="/payload.bin")
    parser.add_argument("--fixture-bytes", type=positive_int, default=8 * 1024 * 1024)
    parser.add_argument("--http-timeout", type=positive_int, default=15)
    parser.add_argument("--iperf-seconds", type=positive_int, default=5)
    parser.add_argument("--udp-bitrate", default="10M")
    parser.add_argument("--capture-helper", help="executable accepting start|stop POLICY OUTPUT_DIRECTORY")
    args = parser.parse_args()
    if not args.fixture_path.startswith("/") or any(c in args.fixture_path for c in "\r\n?#"):
        parser.error("--fixture-path must be an absolute URL path without query or fragment")
    if not re.fullmatch(r"[1-9][0-9]*[KMG]?", args.udp_bitrate):
        parser.error("--udp-bitrate must be a positive integer with optional K/M/G suffix")
    if args.capture_helper:
        args.capture_helper = str(pathlib.Path(args.capture_helper).resolve())
    evaluate(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
