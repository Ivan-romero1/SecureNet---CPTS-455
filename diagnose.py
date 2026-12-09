#!/usr/bin/env python3
"""Capture a bounded HTTPS probe at client, router, and server simultaneously."""
import datetime
import time

import lab


def main():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = lab.ARTIFACTS / ("diagnosis-" + stamp)
    output.mkdir(parents=True)
    lab.run(["docker", "build", "-t", "securenet-capture-evidence", "./capture"])
    started = []
    try:
        for service in ("it-client", "router", "web"):
            container = lab.compose("ps", "-q", service, capture=True).stdout.strip()
            if not container:
                raise RuntimeError(f"{service} is not running")
            name = f"securenet-diag-{stamp.lower()}-{service}"
            lab.run(["docker", "run", "-d", "--name", name,
                     "--network", f"container:{container}", "--cap-drop", "ALL",
                     "--cap-add", "NET_RAW", "-v", f"{output}:/evidence",
                     "securenet-capture-evidence", "tcpdump", "-U", "-ni", "any",
                     "-w", f"/evidence/{service}.pcap"])
            started.append(name)
            deadline = time.monotonic() + 15
            while True:
                logs = lab.run(["docker", "logs", name], capture=True)
                state = lab.run(["docker", "inspect", "--format",
                                 "{{.State.Running}}", name], capture=True)
                if state.stdout.strip() != "true":
                    raise RuntimeError(f"{service} capture exited before readiness")
                if "listening on any" in logs.stdout + logs.stderr:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"{service} capture readiness timed out")
                time.sleep(0.2)
        result = lab.exec_in("it-client", "curl", "-kvsS", "--resolve",
                             "web.lab:443:10.10.20.10", "--connect-timeout", "2",
                             "--max-time", "3", "--http1.1", "https://web.lab/",
                             check=False, capture=True)
        (output / "probe.txt").write_text(
            f"exit={result.returncode}\n{result.stdout}{result.stderr}")
        print(f"HTTPS probe exit={result.returncode}")
        for service in ("it-client", "router", "web"):
            result = lab.exec_in(service, "ip", "route", capture=True)
            (output / f"{service}-routes.txt").write_text(result.stdout)
        result = lab.exec_in("router", "iptables-save", "-c", capture=True)
        (output / "firewall.txt").write_text(result.stdout)
    finally:
        for name in started:
            lab.run(["docker", "stop", name], check=False)
            lab.run(["docker", "rm", name], check=False)
    for service in ("it-client", "router", "web"):
        result = lab.run(["docker", "run", "--rm", "--network", "none",
                          "-v", f"{output}:/evidence:ro", "securenet-capture-evidence",
                          "tcpdump", "-nn", "-r", f"/evidence/{service}.pcap"],
                         capture=True)
        (output / f"{service}.txt").write_text(result.stdout + result.stderr)
    print(output)


if __name__ == "__main__":
    main()
