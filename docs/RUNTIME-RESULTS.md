### Verified experiment and interpretation

The completed dataset is `artifacts/evaluation-20261209T035554.918356Z-cda4f85d/`.
Collection ran from 2026-12-09 03:55:54 UTC through 04:05:06 UTC.
All 222 trials matched the expected policy: 150/150 authorized application or
transport successes and 72/72 expected network nonresponses, with zero skips,
fallbacks, unexpected successes, or allowed-path timeouts.
The 72 expected denials comprise 54 guest trials, 6 authorized HTTP/3 trials
under block-quic, and 12 authorized TCP/80 controls under segmented/block-quic.
They are not counted as successful connections.

Every one of the 20 permitted HTTP/3 transfers negotiated version 3 and returned
all 8,388,608 bytes. Under block-quic both authorized clients still completed
all 20 TCP HTTPS trials (10 HTTP/1.1 and 10 HTTP/2); their 6 HTTP/3 attempts
were denied. Baseline and segmented therefore provide a positive QUIC control
for interpreting block-quic. TCP/80 returned the expected 308 redirect in
baseline and was denied by the narrower policies.

The following illustrative medians use five successful trials per cell.
Full per-client statistics, individual observations and denominators are in
the generated tables and raw CSV.

| IT client metric | Baseline | Segmented | Block-quic |
|---|---:|---:|---:|
| HTTP/1.1 fresh-connection TTFB, ms | 2.152 | 2.012 | 1.755 |
| HTTP/2 fresh-connection TTFB, ms | 2.062 | 2.146 | 2.130 |
| HTTP/3 fresh-connection TTFB, ms | 2.582 | 2.352 | Not connected |
| HTTP/1.1 application throughput, Mbit/s | 4245.784 | 4467.967 | 4931.212 |
| HTTP/3 application throughput, Mbit/s | 3482.557 | 3148.581 | Not connected |
| TCP iperf receiver throughput, Gbit/s | 78.481 | 79.395 | 78.657 |

HTTP/3 was slower than HTTP/1.1 for this fresh-connection 8 MiB workload in the
IT median samples. This is a descriptive observation, not evidence that QUIC
is generally slower or that segmentation caused a speed change. Only five
serial observations per cell were collected, policy order was fixed, there was
no randomized crossover or dedicated warm-up, and other host workloads were
not controlled. The approximately 78–79 Gbit/s TCP iperf values measure an
in-memory virtual path, not physical NIC or Internet capacity. Application and
TCP iperf throughputs must not be pooled or substituted for each other.

All 30 authorized UDP iperf trials reported zero loss: 0 lost of 129,554
receiver-reported datagrams in total. Each trial offered 10 Mbit/s for five
seconds using one stream; raw `test_start` records report 1,448-byte UDP
payloads. Receiver jitter and throughput remain separate measurements. This
establishes no observed loss at the tested light load, not a loss-free network
under saturation. Guest UDP trials could not establish their TCP control
channel, so they do not provide a UDP data-loss percentage.

HTTP/3 wire packet loss, QUIC congestion behavior under injected loss, true
path RTT under every policy, WAN performance, and statistical firewall overhead
were not measured reliably in this experiment. Router `any` captures duplicate
ingress and egress observations; treating those as retransmissions would be
incorrect. No QUIC application payload decryption was performed.

### Platform and reproducibility

The host was an Apple M4, ARM64 macOS 26.3, with 10 CPUs and 24 GiB RAM.
Docker Desktop 4.51.0 used context `desktop-linux`, Engine 28.5.2,
Linux kernel 6.12.54-linuxkit, 10 allocated CPUs and 16,748,421,120 bytes
allocated VM memory. Exact image identifiers, client package inventories and
commands are retained in the evaluation directory; supplemental server and
host details are in `artifacts/environment.json`.

Clients used native aarch64 curl 8.23.0, GnuTLS 3.8.14, ngtcp2 1.22.1,
nghttp3 1.13.1, nghttp2 1.69.0, and iperf 3.19.1. The servers used Caddy
2.11.9 and iperf 3.17.1; the firewall used iptables 1.8.11 (nf_tables).
Offline packet analysis used TShark/Wireshark 4.6.8; capture used tcpdump 4.99.5.
No amd64 emulation or HTTP/2 fallback was used to establish HTTP/3.

The running collector had loaded its source before the independent review
hardened expected-denial classification. Every saved raw trial was subsequently
reclassified offline using the corrected classifier: 222/222 passed.
`validation.json` hashes the CSV, current classifier, validator and all 248 raw
command files; it does not mislabel the current source as a captured copy of
the original running source. Future evaluations save their collector source
at startup. Server version probes added after startup were collected separately
in `artifacts/environment.json`. Raw data was not rewritten.

### Packet-level enforcement evidence

The normal entry point `python3 demo.py` passed all 18 probes in
`artifacts/demo-20261209T040540367414Z/`. Each allowed flow had a positive
source/destination/protocol ACCEPT delta and matching router ingress, egress,
and server-response packets. Each denied flow had a positive DROP delta,
ingress packets, no forwarding or reverse response, and no client evidence of
completed connection/TLS or returned HTTP status/body.
All three captures stopped cleanly with zero kernel capture drops.

Representative frame references from
`artifacts/packet-analysis-20261209T040734.855634Z/summary.md`:

| Observation | Capture and frames |
|---|---|
| Original IT SYN and retransmission, no reply | `diagnosis/before-it-client.pcap`, frames 1–2; router/web captures empty |
| Repaired TCP handshake at router | `diagnosis-20261209T035405Z/router.pcap`, SYN 1, SYN/ACK 3, ACK 5 |
| Baseline IT QUIC v1 Initial in both directions | Demo `baseline.pcap`, client 31/32 and server 33/34 |
| Segmented IT QUIC v1 Initial in both directions | Demo `segmented.pcap`, client 37/38 and server 39/40 |
| Segmented guest TCP/QUIC ingress only | Demo `segmented.pcap`, TCP 129–131, QUIC Initial 132–133 |
| Block-quic authorized IT Initial denied | Demo `block-quic.pcap`, 33–34, ingress only |
| Block-quic TCP HTTPS remains routed | Demo `block-quic.pcap`, SYN 1, SYN/ACK 3, ACK 5 |

QUIC v1 Initial packets corroborate transport behavior. The curl negotiated
version and complete application transfer establish HTTP/3 success.
The original capture startup did not yet check explicit tcpdump readiness, so
empty captures alone are not conclusive; the independent host-rule counter
delta, local Caddy control and corrected-path evidence corroborate the diagnosis.
The final demo synchronizes capture readiness and verifies every flow.

`python3 verify_isolation.py` additionally passed 12 guest ICMP probes across
the three policies against IT, management, web, and the router itself.
`artifacts/isolation-20261209T040642239119Z/results.json` records two dropped
echo requests per probe with matching INPUT or FORWARD denial counters.
These intentional firewall drops are functional isolation results, not a
performance packet-loss experiment.

### Verification and proposal completion

The original 13 unit tests passed before the changes. After incorporating
Ivan's two additional parser tests and the evaluator, demo, and evidence
validation regressions, all 41 unit tests pass (`artifacts/unit-tests.txt`).
Compose validation, the live smoke test with actual HTTP/3, the 222-trial
evaluation, its offline revalidation, the 18-probe packet demo and 12 additional
guest-isolation probes passed. The lab was restored to segmented policy.
Final opening/visual checks are recorded separately in the release verification
receipt so document-generation success is not confused with visual verification.

| Proposal deliverable | Status and evidence |
|---|---|
| Multi-segment functioning network and policies | Completed for the Docker adaptation; current Compose, routes, rule snapshots and live tests |
| TCP/QUIC testing, latency, throughput and loss | Completed for specified workloads; raw CSV/JSON, negotiated versions, UDP loss; limitations above |
| Graphs, tables, packet captures and analysis | Generated from measured data; per-policy captures and frame-level analysis |
| Architecture/configuration, scripts and setup | Local source, architecture SVG/PNG, README, demo and build instructions |
| Report, presentation, technical demonstration | PDF/Markdown report, PDF/PPTX slides; normal demo entry point passed |
| VirtualBox/OPNsense/802.1Q/WAN architecture | Not completed; missing VM disks, unimplemented trunk and external client, differing VM addressing/policies |
| Instructor acceptance and rubric compliance | Unresolved: no rubric or substitution approval supplied |

Before submission, the team must obtain instructor acceptance of the explicitly
labeled Docker adaptation or supply and validate the missing VM environment.
Logan's guest `.30` versus proposal guest `.40` conflict and broad LAN rules
must be resolved before running equivalent VM trials. No VM timing or security
results are claimed. No changes have been pushed or published.
