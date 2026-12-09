#!/usr/bin/env python3
"""Verify guest ICMP isolation to each segment and the router, with counters."""
import datetime
import json
import re

import lab


def drop_count(rules, destination):
    if destination == "10.10.40.1":
        pattern = r"^\[(\d+):\d+\] -A INPUT -i \S+ -j DROP$"
    else:
        pattern = r"^\[(\d+):\d+\] -A FORWARD -s 10\.10\.40\.0/24 -j DROP$"
    matches = re.findall(pattern, rules, re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one guest denial rule")
    return int(matches[0])


def main():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = lab.ARTIFACTS / f"isolation-{stamp}"
    output.mkdir(parents=True)
    rows = []
    try:
        for policy in ("baseline", "segmented", "block-quic"):
            lab.exec_in("router", "/bin/sh", "/scripts/set-policy.sh", policy)
            for destination in ("10.10.10.10", "10.10.30.10", "10.10.20.10", "10.10.40.1"):
                before = lab.exec_in("router", "iptables-save", "-c", capture=True).stdout
                probe = lab.exec_in("guest-client", "ping", "-n", "-c", "2", "-W", "1",
                                    destination, check=False, capture=True)
                after = lab.exec_in("router", "iptables-save", "-c", capture=True).stdout
                delta = drop_count(after, destination) - drop_count(before, destination)
                passed = probe.returncode == 1 and "100% packet loss" in probe.stdout and delta >= 2
                rows.append(dict(policy=policy, source="guest-client", destination=destination,
                                 protocol="ICMP", exit_code=probe.returncode, deny_delta=delta,
                                 passed=passed, stdout=probe.stdout, stderr=probe.stderr,
                                 firewall_before=before, firewall_after=after))
                (output / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
                if not passed:
                    raise RuntimeError(f"Guest isolation failed: {policy} {destination}")
    finally:
        lab.exec_in("router", "/bin/sh", "/scripts/set-policy.sh", "segmented")
    print(f"PASS: {len(rows)} guest isolation probes; segmented restored; {output}")


if __name__ == "__main__":
    main()
