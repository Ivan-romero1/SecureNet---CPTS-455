# Local packet-evidence demonstration

From the project directory, with Docker running:

```sh
python3 lab.py up
python3 demo.py
```

Run this alone: policy changes flush connection state and reset FORWARD counters.
Do not run evaluation, measurements, other probes, or policy commands concurrently.
The demo validates Compose configuration, records status, requires HTTP/3-enabled
curl in all three clients, and runs `lab.test()` before starting any capture.
That smoke test includes a short iperf check; iperf traffic is not captured.
Missing HTTP/3 support is a failure, never a skipped demo check.

### Five-minute presentation walkthrough

1. **0:00 — Topology:** show the team's updated deck, slide 5. Explain the
   four routed Docker segments and the distinction from the proposed VLAN/VM design.
2. **0:45 — Run:** execute `python3 demo.py`. Explain the positive controls
   while it exercises baseline, segmented, and block-quic.
3. **2:00 — Enforcement:** show the final 18-probe PASS, then open the new
   segmented and block-quic captures in Wireshark. Filter `udp.port == 443`
   and contrast the bidirectional authorized exchange with ingress-only drops.
4. **3:00 — Performance:** show slides 10–11. Explain five trials per successful
   cell, fresh-connection TTFB, HTTP application versus TCP iperf throughput,
   and zero observed UDP loss at the tested 10 Mbit/s load.
5. **4:00 — Diagnosis and limits:** show slides 8 and 13. The original SYN
   stopped before the router; the bridge fix restored routing without changing
   router policy. Close with the missing VM disks and instructor-substitution decision.

The script restores segmented policy. The measured 222-trial dataset is already
saved; do not rerun the full performance evaluation during a short presentation.

## Walkthrough and expected results

The demo applies `baseline`, `segmented`, then `block-quic`. Each policy gets a
separate router capture and six serial requests to the small fixture `/` at
`https://web.lab/`, resolved explicitly to `10.10.20.10:443`. No host port
publication is needed. Requests use the lab's self-signed certificate with `-k`.

| Source | Address | baseline | segmented | block-quic |
|---|---|---|---|---|
| IT | `10.10.10.10` | TCP + HTTP/3 allowed | TCP + HTTP/3 allowed | TCP allowed, HTTP/3 denied |
| Management | `10.10.30.10` | TCP + HTTP/3 allowed | TCP + HTTP/3 allowed | TCP allowed, HTTP/3 denied |
| Guest | `10.10.40.10` | Both denied | Both denied | Both denied |

TCP uses `--http1.1` and must report exactly HTTP version `1.1` and status `200`.
QUIC uses `--http3-only` and must report exactly version `3` and status `200`;
there is no fallback to TCP. Expected denials require a recognized curl connection
failure/timeout, curl JSON reporting zero HTTP status, downloaded bytes, connection
count, TCP-connect time and TLS-connect time, **and** an increase in the applicable router DROP counter:
the explicit guest rule or, for blocked IT/management QUIC, the FORWARD default
DROP policy. Partial responses or established connections never count as denials.
Allowed requests also require the matching source/destination ACCEPT counter to
increase (the broader server-subnet rule in baseline, exact protocol/443 rule in
segmented and block-quic). A timeout on an allowed request fails the run. These are HTTPS
functional checks; the demo does not assert guest ICMP isolation.

## Saved evidence

Each invocation creates `artifacts/demo-<UTC timestamp>/` containing:

- `config.txt`, `status.txt`, `lab-test.txt`: preflight and smoke-test evidence.
- `probes.json` and `probes.csv`: timestamps, expectations, actual versions,
  exit codes, allow/deny counter deltas, source/destination tuples, protocol,
  packet-verification results, curl JSON stdout/stderr, and pass/fail results.
- `<policy>.pcap`: full-snapshot router packets matching server port 443 only.
- `<policy>-packets.txt`: readable numeric-address tcpdump decode; per-probe
  `*-packets.txt` files contain protocol/tuple-filtered decodes.
- `<policy>-capture.log`: readiness message and final capture statistics.
- `<policy>-capture-state.json`, `<policy>-decode.log`: shutdown/decode diagnostics.
- `*-firewall-before.txt`, `*-firewall-after.txt`: complete `iptables-save -c`
  snapshots per policy and per probe.
- `restored-segmented-firewall.txt`, `result.json`: restoration and overall verdict.

Only fixture traffic is intended; use no credentials or personal payloads.
TLS payloads remain encrypted. Capturing `any` may show a forwarded packet on
both ingress and egress; packet counts are not unique request counts or performance
measurements. Dropped packets can appear at ingress even though they never reach
the web server.

The capture image `securenet-capture-evidence` is built from `capture/Dockerfile`
only if absent. Each helper shares the router's network namespace, drops all
capabilities except `NET_RAW`, and must announce tcpdump readiness in Docker logs
within 15 seconds before probes begin. Shutdown sends SIGINT, saves statistics,
and requires a clean exit, nonzero captured packets, and zero kernel capture
drops. Offline decoding uses `--network none`. Each request binds a distinct
local port from a randomly selected base in 40000–58999 (to reduce rerun
TIME_WAIT collisions; binding failures fail the demo).
For every exact protocol/source/destination tuple, Linux cooked capture
directions must show ingress. Allowed flows must additionally show outbound
forwarding and inbound/outbound server responses. Denied flows must show no
forwarded request or server response. Empty captures, wrong tuples, and missing
direction evidence fail verification. A probe's initial printed PASS covers its
curl/counter check; the final overall PASS additionally requires packet evidence.

On success, failure, or Ctrl-C, the script attempts to restore `segmented` and
stop/remove only the helpers it created. Failures exit nonzero and preserve
partial evidence. If restoration fails (for example Docker becomes unavailable),
restore it once Docker is available with `python3 lab.py policy segmented`.

## Wireshark

Open each `<policy>.pcap` locally. Useful display filters:

```text
ip.addr == 10.10.20.10 && tcp.port == 443
ip.addr == 10.10.20.10 && udp.port == 443
ip.addr == 10.10.40.10
ip.addr == 10.10.10.10 && udp.port == 443
ip.addr == 10.10.30.10 && tcp.port == 443
tcp.flags.syn == 1
quic
```

Compare successful bidirectional traffic with guest attempts and blocked QUIC.
Use `udp.port == 443` if Wireshark does not dissect QUIC. Encrypted packet
appearance alone does not prove the negotiated HTTP version: correlate the
serial probes and timestamps with `probes.json` and firewall counter deltas.
