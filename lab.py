#!/usr/bin/env python3
"""Cross-platform entry point for the SecureNet Docker Compose lab."""
import argparse
import csv
import datetime as dt
import json
import pathlib
import re
import shlex
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent
ARTIFACTS = ROOT / "artifacts"


def run(args, *, capture=False, check=True):
    result = subprocess.run(args, cwd=ROOT, text=True, encoding="utf-8", errors="replace",
                            capture_output=capture)
    if result.returncode and check:
        if capture and result.stderr:
            print(result.stderr, file=sys.stderr, end="")
        raise RuntimeError(f"Command failed ({result.returncode}): {args!r}")
    return result


def compose(*args, capture=False, check=True, file="compose.yaml"):
    return run(["docker", "compose", "-f", file, *args], capture=capture, check=check)


def exec_in(service, *args, check=True, capture=False):
    return compose("exec", "-T", service, *args, check=check, capture=capture)


def check_ok(service, *args):
    result = exec_in(service, *args, check=False, capture=True)
    if result.returncode:
        raise RuntimeError(f"{service}: expected command to succeed: {args!r}\n"
                           f"exit={result.returncode}; stderr={result.stderr.strip()}")
    return result


def expected_network_denial(service, args, result):
    """Only accept recognizable connection failures, never arbitrary exec failures."""
    if args and args[0] == "curl" and result.returncode in (7, 28):
        # Curl emits its numeric exit code for connection failure / timeout.
        return re.search(r"curl:\s*\((?:7|28)\)", result.stderr or "") is not None
    if args and args[0] == "iperf3" and result.returncode:
        diagnostic = f"{result.stdout or ''}\n{result.stderr or ''}".lower()
        return ("unable to connect to server" in diagnostic and
                ("connection refused" in diagnostic or "timed out" in diagnostic or
                 "timeout" in diagnostic))
    return False


def check_blocked(service, *args):
    result = exec_in(service, *args, check=False, capture=True)
    if not expected_network_denial(service, args, result):
        raise RuntimeError(f"{service}: expected a network denial, got exit={result.returncode}: "
                           f"{(result.stderr or result.stdout or '').strip()}")


def wait_for_endpoint(service, resolve, *, timeout=30):
    """Wait boundedly for a real HTTPS response; fail immediately on exec/config errors."""
    deadline = time.monotonic() + timeout
    args = ("curl", "-kfsS", *resolve, "--connect-timeout", "2", "--max-time", "4",
            "--http1.1", "https://web.lab/")
    while True:
        result = exec_in(service, *args, check=False, capture=True)
        if result.returncode == 0:
            return
        if not expected_network_denial(service, args, result):
            raise RuntimeError(f"{service}: endpoint readiness probe failed unexpectedly "
                               f"(exit={result.returncode}): {(result.stderr or '').strip()}")
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{service}: HTTPS endpoint not ready after {timeout}s: "
                               f"{(result.stderr or '').strip()}")
        time.sleep(min(1, max(0, deadline - time.monotonic())))


def require_http3(result, service):
    version = re.search(r"http_version=([^\s;]+)", result.stdout)
    if not version or version.group(1) != "3":
        raise RuntimeError(f"{service}: curl did not negotiate HTTP/3: {result.stdout.strip()!r}")


def has_forward_permit(rules, *, source, destination, protocol, port):
    """Match an iptables -S rule by option/value, independent of option ordering."""
    aliases = {
        "-s": "source", "--source": "source",
        "-d": "destination", "--destination": "destination",
        "-p": "protocol", "--protocol": "protocol",
        "--dport": "port",
        "-j": "target", "--jump": "target",
    }
    expected = {"source": source, "destination": destination, "protocol": protocol,
                "port": str(port), "target": "ACCEPT"}
    for line in rules.splitlines():
        tokens = shlex.split(line)
        if len(tokens) < 3 or tokens[:2] != ["-A", "FORWARD"]:
            continue
        values = {}
        negate_next = False
        for index, token in enumerate(tokens[2:], start=2):
            if token == "!":
                negate_next = True
                continue
            key = aliases.get(token)
            if key is None or index + 1 >= len(tokens):
                negate_next = False
                continue
            value = tokens[index + 1]
            negated = negate_next or value.startswith("!")
            if value.startswith("!"):
                value = value[1:]
            values[key] = (value, negated)
            negate_next = False
        if all(values.get(key) == (value, False) for key, value in expected.items()):
            return True
    return False


def test():
    run(["docker", "version", "--format", "{{.Server.Version}}"], capture=True)
    run(["docker", "compose", "version", "--short"], capture=True)
    curl = exec_in("it-client", "curl", "--version", capture=True).stdout.splitlines()[0]
    print(f"Client {curl}")
    resolve = ["--resolve", "web.lab:443:10.10.20.10"]
    # Start from a known policy before generating traffic. Applying segmented also
    # clears its counters, so the checks below only see this run's probes.
    compose("exec", "-T", "router", "/bin/sh", "/scripts/set-policy.sh", "segmented")
    print("Starting from segmented policy; test always leaves segmented policy applied.")
    # `up -d` is asynchronous; don't mistake startup delay for a policy result.
    wait_for_endpoint("it-client", resolve)
    wait_for_endpoint("management-client", resolve)
    check_ok("it-client", "curl", "-kfsS", *resolve, "--connect-timeout", "3", "--max-time", "5",
             "--http1.1", "https://web.lab/")
    check_ok("management-client", "curl", "-kfsS", *resolve, "--connect-timeout", "3", "--max-time", "5",
             "--http1.1", "https://web.lab/")
    check_blocked("guest-client", "curl", "-kfsS", *resolve, "--connect-timeout", "3", "--max-time", "5",
                  "--http1.1", "https://web.lab/")
    check_ok("it-client", "iperf3", "-c", "10.10.20.11", "--connect-timeout", "3000", "-t", "1")
    check_blocked("guest-client", "iperf3", "-c", "10.10.20.11", "--connect-timeout", "3000", "-t", "1", "-i", "1")
    curl_version = exec_in("it-client", "curl", "--version", capture=True).stdout
    help_text = exec_in("it-client", "curl", "--help", "all", capture=True).stdout
    features = next((line for line in curl_version.splitlines() if line.startswith("Features:")), "")
    http3_available = "--http3-only" in help_text and "HTTP3" in features
    if not http3_available:
        print("SKIP: curl lacks a compiled-in HTTP/3 feature; QUIC checks are unavailable, not passed. "
              "Use an HTTP/3-enabled client build to run them.", file=sys.stderr)
    else:
        h3 = check_ok("it-client", "curl", "-kfsS", *resolve, "--http3-only", "--connect-timeout", "3",
                      "--max-time", "5", "-w", "http_version=%{http_version}", "https://web.lab/")
        require_http3(h3, "it-client")
    print("FORWARD counters after allowed/denied smoke traffic:")
    counters = exec_in("router", "iptables", "-L", "FORWARD", "-nvx", capture=True)
    rows = [line.split() for line in counters.stdout.splitlines()]
    if not any(len(row) > 7 and row[2] == "DROP" and row[7] == "10.10.40.0/24" and int(row[0]) > 0
               for row in rows):
        raise RuntimeError("guest deny rule counter did not increment")
    if not any(len(row) > 8 and row[2] == "ACCEPT" and row[3] == "tcp" and
               row[7] == "10.10.10.0/24" and row[8] == "10.10.20.10" and int(row[0]) > 0
               for row in rows):
        raise RuntimeError("IT-to-server TCP/443 allow counter did not increment")
    print(counters.stdout, end="")
    compose("exec", "-T", "router", "/bin/sh", "/scripts/set-policy.sh", "block-quic")
    try:
        rules = exec_in("router", "iptables", "-S", "FORWARD", capture=True).stdout
        tcp_permit = has_forward_permit(rules, source="10.10.10.0/24",
                                        destination="10.10.20.10/32", protocol="tcp", port=443)
        udp_permit = has_forward_permit(rules, source="10.10.10.0/24",
                                        destination="10.10.20.10/32", protocol="udp", port=443)
        if not tcp_permit or udp_permit:
            raise RuntimeError("block-quic policy must retain TCP/443 and remove UDP/443 permits")
        if http3_available:
            check_blocked("it-client", "curl", "-kfsS", *resolve, "--http3-only", "--connect-timeout", "3",
                          "--max-time", "5", "https://web.lab/")
        tcp = check_ok("it-client", "curl", "-kfsS", *resolve, "--http1.1", "--connect-timeout", "3",
                       "--max-time", "5", "-w", "http_version=%{http_version}", "https://web.lab/")
        if "http_version=1.1" not in tcp.stdout:
            raise RuntimeError(f"block-quic policy did not retain TCP HTTP/1.1: {tcp.stdout.strip()!r}")
    finally:
        compose("exec", "-T", "router", "/bin/sh", "/scripts/set-policy.sh", "segmented")
    print("PASS: required policy smoke checks completed")


def measure():
    wait_for_endpoint("it-client", ["--resolve", "web.lab:443:10.10.20.10"])
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = ARTIFACTS / f"measurements-{stamp}.csv"
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(["timestamp_utc", "source", "measurement", "details"])
        for service in ("it-client", "management-client", "guest-client"):
            now = dt.datetime.now(dt.timezone.utc).isoformat()
            result = exec_in(service, "curl", "-kfsS", "-o", "/dev/null", "-w",
                             "http_code=%{http_code};time_total_s=%{time_total}",
                             "--resolve", "web.lab:443:10.10.20.10", "--connect-timeout", "3", "--max-time", "5",
                             "--http1.1",
                             "https://web.lab", check=False, capture=True)
            details = result.stdout.strip() if result.returncode == 0 else "blocked_or_failed"
            writer.writerow([now, service, "https_tcp", details])
        curl_version = exec_in("it-client", "curl", "--version", capture=True).stdout.splitlines()[0]
        writer.writerow([dt.datetime.now(dt.timezone.utc).isoformat(), "it-client", "curl_version", curl_version])
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        result = exec_in("it-client", "iperf3", "-c", "10.10.20.11", "--connect-timeout", "3000", "-t", "5", "-J",
                         capture=True)
        report = json.loads(result.stdout)
        sender = report.get("end", {}).get("sum_sent", {})
        receiver = report.get("end", {}).get("sum_received", {})
        details = (f"iperf3={report.get('start', {}).get('version', 'unknown')};"
                   f"sender_bps={sender.get('bits_per_second', 'n/a')};"
                   f"receiver_bps={receiver.get('bits_per_second', 'n/a')};"
                   f"retransmits={sender.get('retransmits', 'n/a')}")
        writer.writerow([now, "it-client", "iperf3_tcp", details])
        writer.writerow([dt.datetime.now(dt.timezone.utc).isoformat(), "lab", "docker_version",
                         run(["docker", "version", "--format", "{{.Server.Version}}"], capture=True).stdout.strip()])
        writer.writerow([dt.datetime.now(dt.timezone.utc).isoformat(), "lab", "compose_version",
                         run(["docker", "compose", "version", "--short"], capture=True).stdout.strip()])
        rules = exec_in("router", "iptables", "-S", "FORWARD", capture=True).stdout
        writer.writerow([dt.datetime.now(dt.timezone.utc).isoformat(), "router", "forward_rules",
                         ";".join(line.strip() for line in rules.splitlines())])
    print(f"Wrote {path.relative_to(ROOT)}")
    print("Exploratory container-level samples only; not packet-loss, wire-speed, or statistically complete benchmarks.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    config = sub.add_parser("config", help="validate core Compose configuration")
    config.add_argument("--opnsense", action="store_true", help="validate separate OPNsense file")
    sub.add_parser("up", help="build and start the core lab")
    sub.add_parser("down", help="stop/remove core lab containers and networks")
    sub.add_parser("status", help="show core lab status")
    sub.add_parser("test", help="run functional policy checks")
    sub.add_parser("measure", help="write exploratory CSV measurements")
    policy = sub.add_parser("policy", help="apply a firewall policy")
    policy.add_argument("mode", choices=["baseline", "segmented", "block-quic"])
    capture = sub.add_parser("capture", help="start/stop optional router packet capture")
    capture.add_argument("action", choices=["start", "stop"])
    args = parser.parse_args()
    if args.command == "config":
        compose("config", "--quiet", file="compose.opnsense.yaml" if args.opnsense else "compose.yaml")
    elif args.command == "up":
        compose("up", "-d", "--build")
    elif args.command == "down":
        compose("--profile", "capture", "down")
    elif args.command == "status":
        compose("ps")
    elif args.command == "test":
        test()
    elif args.command == "measure":
        measure()
    elif args.command == "policy":
        compose("exec", "-T", "router", "/bin/sh", "/scripts/set-policy.sh", args.mode)
    elif args.command == "capture":
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        if args.action == "start":
            compose("--profile", "capture", "up", "-d", "capture")
        else:
            compose("stop", "capture")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
