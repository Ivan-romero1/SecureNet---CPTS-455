#!/usr/bin/env python3
"""Run serial functional policy demonstrations and retain router packet evidence."""
import contextlib
import csv
import datetime as dt
import json
import random
import re
import shlex
import sys
import time

import lab

IMAGE = "securenet-capture-evidence"
POLICIES = ("baseline", "segmented", "block-quic")
CLIENTS = ("it-client", "management-client", "guest-client")
SOURCE_IPS = dict(zip(CLIENTS, ("10.10.10.10", "10.10.30.10", "10.10.40.10")))


def write(path, text):
    path.write_text(text, encoding="utf-8")


def policy(mode):
    lab.exec_in("router", "/bin/sh", "/scripts/set-policy.sh", mode, capture=True)


def firewall(path):
    text = lab.exec_in("router", "iptables-save", "-c", capture=True).stdout
    write(path, text)
    return text


def denied_packets(rules, guest):
    """Select the exact guest DROP rule or the default FORWARD DROP counter."""
    pattern = (r"^\[(\d+):\d+\] -A FORWARD -s 10\.10\.40\.0/24 -j DROP$"
               if guest else r"^:FORWARD DROP \[(\d+):\d+\]$")
    matches = re.findall(pattern, rules, re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError("Cannot identify the expected firewall denial counter")
    return int(matches[0])


def allowed_packets(rules, mode, client, protocol):
    source = SOURCE_IPS[client].rsplit(".", 1)[0] + ".0/24"
    expected = {"-s": source, "-d": "10.10.20.0/24" if mode == "baseline"
                else "10.10.20.10/32", "-j": "ACCEPT"}
    if mode != "baseline":
        expected.update({"-p": protocol, "--dport": "443"})
    matches = []
    for line in rules.splitlines():
        match = re.match(r"^\[(\d+):\d+\] (-A FORWARD .+)$", line)
        if not match:
            continue
        tokens = shlex.split(match[2])
        if "!" in tokens:
            continue
        values = dict(zip(tokens[::2], tokens[1::2]))
        if all(values.get(key) == value for key, value in expected.items()):
            matches.append(int(match[1]))
    if len(matches) != 1:
        raise RuntimeError("Cannot identify the expected source/destination ACCEPT counter")
    return matches[0]


def curl_passed(result, allowed, version):
    try:
        data = json.loads(result.stdout)
    except (ValueError, TypeError):
        return False, ""
    if not isinstance(data, dict):
        return False, ""
    actual = str(data.get("http_version", ""))
    if allowed:
        return (result.returncode == 0 and actual == version and
                data.get("http_code") == 200), actual
    fields = ("http_code", "size_download", "num_connects", "time_connect", "time_appconnect")
    # Missing telemetry is not evidence of a pre-connection denial.
    no_connection = all(type(data.get(key)) in (int, float) and data[key] == 0
                        for key in fields)
    denied = (result.returncode in (7, 28) and no_connection and
              re.search(rf"curl:\s*\({result.returncode}\)", result.stderr) is not None)
    return denied, actual


def require_http3():
    for client in CLIENTS:
        version = lab.exec_in(client, "curl", "--version", capture=True).stdout
        help_text = lab.exec_in(client, "curl", "--help", "all", capture=True).stdout
        features = next((line for line in version.splitlines()
                         if line.startswith("Features:")), "")
        if "HTTP3" not in features.split() or "--http3-only" not in help_text:
            raise RuntimeError(f"{client}: HTTP/3 support is required; demo never skips it")


def save_probes(output, rows):
    write(output / "probes.json", json.dumps(rows, indent=2) + "\n")
    if rows:
        with (output / "probes.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def probe(output, rows, mode, client, version, port_base):
    label = f"{mode}-{client}-h{version}"
    before = firewall(output / f"{label}-firewall-before.txt")
    allowed = client != "guest-client" and not (mode == "block-quic" and version == "3")
    local_port = port_base + len(rows)
    protocol = "udp" if version == "3" else "tcp"
    args = ["curl", "-kfsS", "--resolve", "web.lab:443:10.10.20.10",
            "--connect-timeout", "3", "--max-time", "5",
            "--http3-only" if version == "3" else "--http1.1",
            "--local-port", str(local_port), "-o", "/dev/null", "-w", "%{json}",
            "https://web.lab/"]
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
    result = lab.exec_in(client, *args, check=False, capture=True)
    after = firewall(output / f"{label}-firewall-after.txt")
    passed, actual = curl_passed(result, allowed, version)
    denial_delta = 0
    allow_delta = 0
    if allowed:
        allow_delta = (allowed_packets(after, mode, client, protocol) -
                       allowed_packets(before, mode, client, protocol))
        passed = passed and allow_delta > 0
    else:
        denial_delta = (denied_packets(after, client == "guest-client") -
                        denied_packets(before, client == "guest-client"))
        passed = passed and denial_delta > 0
    rows.append({
        "timestamp_utc": timestamp, "policy": mode, "client": client,
        "requested_http_version": version, "expected": "allow" if allowed else "deny",
        "source_ip": SOURCE_IPS[client], "source_port": local_port,
        "remote_ip": "10.10.20.10", "remote_port": 443, "protocol": protocol,
        "exit_code": result.returncode, "actual_http_version": actual,
        "deny_packets_delta": denial_delta, "allow_packets_delta": allow_delta,
        "packet_verified": None, "passed": passed,
        "stdout": result.stdout, "stderr": result.stderr,
    })
    save_probes(output, rows)
    print(f"{'PASS' if passed else 'FAIL'} {mode:10} {client:17} HTTP/{version} "
          f"expected={'allow' if allowed else 'deny'}")
    if not passed:
        raise RuntimeError(f"{label}: unexpected result; see probes.json and firewall evidence")


def start_capture(output, mode, router, owned):
    name = f"securenet-{output.name}-{mode}".lower()
    result = lab.run([
        "docker", "run", "-d", "--name", name, "--network", f"container:{router}",
        "--cap-drop", "ALL", "--cap-add", "NET_RAW", "-v", f"{output}:/evidence",
        IMAGE, "tcpdump", "-U", "-ni", "any", "-s", "0",
        "-w", f"/evidence/{mode}.pcap", "host 10.10.20.10 and port 443",
    ], capture=True)
    # Use the ID returned by our own successful creation, never a shared service.
    container = result.stdout.strip()
    if not container:
        raise RuntimeError("Capture creation returned no container ID")
    owned.append((container, mode))
    deadline = time.monotonic() + 15
    while True:
        logs = lab.run(["docker", "logs", container], capture=True)
        text = logs.stdout + logs.stderr
        write(output / f"{mode}-capture.log", text)
        running = lab.run(["docker", "inspect", "--format", "{{.State.Running}}",
                           container], capture=True).stdout.strip()
        if running != "true":
            raise RuntimeError(f"{mode}: tcpdump exited before readiness; see capture log")
        if "listening on any" in text:
            return container
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{mode}: tcpdump readiness timed out")
        time.sleep(0.2)


def flow_verified(text, row):
    source = re.escape(f"{row['source_ip']}.{row['source_port']}")
    remote = re.escape(f"{row['remote_ip']}.{row['remote_port']}")
    marker = "UDP" if row["protocol"] == "udp" else "Flags"
    forward = rf"\b(In|Out)\s+IP {source} > {remote}:.*\b{marker}\b"
    reverse = rf"\b(In|Out)\s+IP {remote} > {source}:.*\b{marker}\b"
    sent = re.findall(forward, text)
    received = re.findall(reverse, text)
    if row["expected"] == "allow":
        return "In" in sent and "Out" in sent and "In" in received and "Out" in received
    return "In" in sent and "Out" not in sent and not received


def capture_clean(text, state):
    count = re.search(r"(?m)^(\d+) packets? captured$", text)
    drops = re.search(r"(?m)^(\d+) packets? dropped by kernel$", text)
    return (not state["Running"] and state["ExitCode"] == 0 and
            count is not None and int(count[1]) > 0 and
            drops is not None and int(drops[1]) == 0)


def verify_flows(output, mode, rows):
    failures = []
    for row in rows:
        if row["policy"] != mode:
            continue
        flow_filter = (f"{row['protocol']} and host {row['source_ip']} and "
                       f"host {row['remote_ip']} and port {row['source_port']} and port 443")
        decoded = lab.run([
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "-v", f"{output}:/evidence:ro", IMAGE,
            "tcpdump", "-nn", "-tttt", "-r", f"/evidence/{mode}.pcap", flow_filter,
        ], capture=True, check=False)
        label = f"{mode}-{row['client']}-h{row['requested_http_version']}"
        write(output / f"{label}-packets.txt", decoded.stdout)
        write(output / f"{label}-decode.log", decoded.stderr)
        row["packet_verified"] = decoded.returncode == 0 and flow_verified(decoded.stdout, row)
        row["passed"] = row["passed"] and row["packet_verified"]
        if not row["packet_verified"]:
            failures.append(label)
    save_probes(output, rows)
    if failures:
        raise RuntimeError("Per-flow capture verification failed: " + ", ".join(failures))


def finish_capture(output, container, mode, owned, rows):
    """Flush via SIGINT, preserve diagnostics, decode offline, reject empty evidence."""
    errors = []
    try:
        stop = lab.run(["docker", "stop", "--signal", "SIGINT", "--timeout", "10",
                        container], capture=True, check=False)
        logs = lab.run(["docker", "logs", container], capture=True, check=False)
        text = logs.stdout + logs.stderr
        write(output / f"{mode}-capture.log", text)
        state = lab.run(["docker", "inspect", "--format", "{{json .State}}", container],
                        capture=True)
        write(output / f"{mode}-capture-state.json", state.stdout)
        details = json.loads(state.stdout)
        if stop.returncode or logs.returncode or not capture_clean(text, details):
            errors.append(f"{mode}: capture unclean, empty, or kernel drop count not zero")
        decoded = lab.run([
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "-v", f"{output}:/evidence:ro", IMAGE,
            "tcpdump", "-nn", "-tttt", "-r", f"/evidence/{mode}.pcap",
        ], capture=True, check=False)
        write(output / f"{mode}-packets.txt", decoded.stdout)
        write(output / f"{mode}-decode.log", decoded.stderr)
        if decoded.returncode or not decoded.stdout.strip():
            errors.append(f"{mode}: offline decode failed or contained no packets")
        if not errors:
            verify_flows(output, mode, rows)
    finally:
        removed = lab.run(["docker", "rm", container], capture=True, check=False)
        if removed.returncode:
            errors.append(f"{mode}: failed to remove owned helper {container}")
        else:
            owned.remove((container, mode))
    if errors:
        raise RuntimeError("; ".join(errors))


def main():
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = lab.ARTIFACTS / f"demo-{stamp}"
    output.mkdir(parents=True, exist_ok=False)
    print(f"Evidence: {output}")
    owned = []
    rows = []
    port_base = random.SystemRandom().randrange(40000, 59000)
    errors = []
    try:
        print("Validating config and recording status")
        config = lab.compose("config", "--quiet", capture=True)
        write(output / "config.txt", config.stdout + config.stderr)
        status = lab.compose("ps", capture=True)
        write(output / "status.txt", status.stdout + status.stderr)
        require_http3()
        print("Running lab.test() before packet capture (including its iperf smoke probe)")
        with (output / "lab-test.txt").open("w", encoding="utf-8") as stream:
            with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
                lab.test()
        exists = lab.run(["docker", "image", "inspect", IMAGE], capture=True, check=False)
        if exists.returncode:
            lab.run(["docker", "build", "-t", IMAGE, "./capture"])
        router = lab.compose("ps", "-q", "router", capture=True).stdout.strip()
        if not router or "\n" in router:
            raise RuntimeError("Expected exactly one running router")
        for mode in POLICIES:
            policy(mode)
            firewall(output / f"{mode}-firewall-before.txt")
            container = start_capture(output, mode, router, owned)
            try:
                for client in CLIENTS:
                    for version in ("1.1", "3"):
                        probe(output, rows, mode, client, version, port_base)
            finally:
                try:
                    firewall(output / f"{mode}-firewall-after.txt")
                finally:
                    finish_capture(output, container, mode, owned, rows)
    except (Exception, KeyboardInterrupt) as error:
        errors.append(f"{type(error).__name__}: {error}")
    finally:
        # Restore even if preflight, lab.test(), capture startup, or a probe failed.
        try:
            policy("segmented")
            firewall(output / "restored-segmented-firewall.txt")
        except Exception as error:
            errors.append(f"RESTORE FAILED: {error}")
        for container, mode in list(owned):
            try:
                finish_capture(output, container, mode, owned, rows)
            except Exception as error:
                errors.append(f"Cleanup failed: {error}")
        save_probes(output, rows)
        write(output / "result.json", json.dumps({
            "passed": not errors, "probe_count": len(rows), "errors": errors,
        }, indent=2) + "\n")
    if errors:
        raise RuntimeError("; ".join(errors))
    print(f"PASS: {len(rows)} serial probes; segmented restored. Evidence: {output}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
