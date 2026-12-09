# Enterprise Network Segmentation, Firewall Automation, and QUIC Security


## Measured findings

Authorized connection success: 150/150 (100.0%).

Expected-deny nonresponse: 72/72 (100.0%); corroborate with captures/counters.

Unexpected authorized nonresponse: 0; unexpected denied connection success: 0.

Execution/measurement errors: 0; skipped trials: 0.

Verified HTTP/3 full-fixture success when allowed: 20/20 (100.0%).

Authorized-client HTTP/3 nonresponse under block-QUIC: 6/6 (100.0%).

TCP HTTPS success under block-QUIC: 20/20 (100.0%).

These are observed outcomes on this host, not statistical significance or proof of causality.

## Scope and attribution

This report evaluates a local Docker-based adaptation of the team's proposed virtual enterprise network. It is not a completed VirtualBox/OPNsense experiment. The proposal's goals are controlled inter-segment communication, verification of permitted and denied traffic, and measurement of TCP HTTPS and HTTP/3 behavior under different firewall policies [S1, pp. 2–4].

Warren Christian's assigned role is Technical Fellow / Performance and Monitoring Engineer: packet-capture analysis, performance measurements, troubleshooting, and evaluation. Logan Pooran owns VM setup, subnet configuration, routing, and connectivity; Ivan Romero owns firewall configuration, segmentation, QUIC/TCP testing, and traffic analysis [S1, p. 1]. These assignments describe responsibilities, not proof of individual completed experiments.

The workspace name uses the local date, December 8, 2026. Evidence timestamps retain their original timezone; UTC commands recorded after midnight may legitimately read December 9. Report build time is generated from the actual UTC clock and is separate from experiment time.

## Introduction and research questions

Segmentation limits which users and services can communicate across trust boundaries. A useful security experiment must demonstrate both availability for authorized clients and isolation for unauthorized clients. A timeout alone cannot establish successful firewall enforcement: the same symptom can result from a broken route, a stopped service, an unsupported protocol, or a host-side forwarding failure.

The performance investigation therefore asks three questions. First, can authorized IT and management clients reach the intended services while guest access remains restricted? Second, does explicitly blocking UDP/443 affect verified HTTP/3 while TCP HTTPS remains available? Third, what connection success, request completion time, throughput, and independently measured packet loss are observed under each tested policy? These questions follow the proposal's success criteria and metrics [S1, pp. 3–4].

The Docker implementation is a practical reduced environment for investigation. It does not demonstrate tagged VLAN forwarding, an Open vSwitch trunk, OPNsense enforcement, or an external/WAN test path. Conclusions apply to the measured environment and protocol.

## Source baseline and provenance

The initial local snapshot was verified against main at `ee93617c2d3840ab90144b89e2c34a69396bbbbe`; the verification manifest is preserved in `docs/snapshot-manifest.json` [S5]. The immutable `../local-snapshot/` is the preserved input in the original workspace, while the active final workspace is `project/` under Developer. The builder uses the project-local manifest copy and does not require that sibling backup directory. Original running compose labels referred to a Documents path. Evidence from that deployment describes the original failure; the final evaluation describes the repaired Developer-workspace deployment.

The read-only branch assessment records Ivan's branch at `3013022ed01373415f4283be8f8bc517c0da5a51` and Logan's VM branch at `0237bfa6b8dcd2ce4dc2ab75b721053d2285ff3e`. Ivan's delta supplies parser tests rather than live firewall evidence; Logan's branch supplies VM definitions and an appliance configuration rather than bootable guests [S2].

The proposal is an initial plan, not a supplied grading rubric. Its December 13 completion and December 18 submission milestones are proposal dates, not independently confirmed course requirements [S1, p. 5].

## Architecture and policy model

The proposal diagram specifies an external test client, OPNsense firewall, Open vSwitch 802.1Q trunk, and four VLANs: IT 10 (`10.10.10.0/24`), server 20 (`10.10.20.0/24`), management 30 (`10.10.30.0/24`), and guest 40 (`10.10.40.0/24`), plus a direct management connection [S1, p. 2].

The originally assessed Docker source instead defined four untagged internal bridges and a Linux routing container, with router addresses ending in `.1` and bridge gateways in `.254` [S2]. Following the documented repair, the final topology retains the `.1` routed gateways but has no host bridge IPv4 gateway; it no longer uses `internal: true`. Clients are `10.10.10.10`, `10.10.30.10`, and `10.10.40.10`; web and iperf endpoints are `10.10.20.10` and `10.10.20.11` [S3]. The generated architecture figure represents this final source-defined topology, not proof of successful traffic.

The source baseline allows IT/management forwarding to the server subnet and denies guests. Segmented policy narrows permitted traffic to TCP/UDP 443 on web and TCP/UDP 5201 on iperf. Block-QUIC removes UDP/443 permission. Consequently “baseline” is not an unrestricted network and a guest failure under baseline is expected by design [S2; S4]. TCP/80 is a redirect-only control: authorized clients are expected to receive HTTP 308 under baseline and encounter nonresponse under segmented/block-QUIC. Per-policy before/after rule snapshots accompany the evaluation records.


![Source-defined routed lab](architecture.png)

## Experimental methods

The evidence package records environment versions, image identities, policy snapshots, negotiated client capabilities, and raw command results. Diagnostic records establish endpoint routing and service readiness. Positive-control connections distinguish a reachable service from an uninterpretable negative test. Policy comparisons use fixed workloads and serial trials; metadata records the payload, duration, clients, and servers. Repeated trials describe this host and workload rather than a general production network.

Connection success is the fraction of attempted trials reporting a successful application/protocol outcome. Skipped or unsupported trials are excluded from the attempted denominator and shown separately. A failed expected-deny probe is not automatically a policy pass. Policy effectiveness requires corroborating rule counters, packet observations, and a known-working allowed control. Execution errors remain errors.

HTTP total response time is application request completion time, not ICMP round-trip latency or pure transport handshake latency. Timing summaries include only successful requests and retain explicit units. Negotiated-version validation excludes TCP fallback from HTTP/3 results. QUIC verification requires an actual HTTP/3 exchange, not merely UDP/443 packets or an advertised client option.

Throughput retains the tool's sender/receiver definition, protocol, interval, payload and units. TCP retransmission counts are not a packet-loss percentage. Packet loss uses the explicitly configured UDP trial's receiver counters; missing loss observations remain missing rather than zero. Different tools and payloads are presented as separate metrics.

The evaluator defines six protocols across three clients and three policies. Defaults are five repetitions for expected allows and three for expected denials, totaling 222 trials. Every HTTPS performance request uses a fresh process/connection and transfers the 8 MiB fixture; TTFB includes connection setup and TLS rather than measuring RTT alone. The fixture prepared by `prepare_fixture.py` has SHA-256 `05bf98809cea0b50c341aeca895653a9d6e8389dcb3ffca4a2e5dd4df2ce2582`. HTTP/1.1, HTTP/2, and HTTP/3 results require the expected negotiated version, HTTP 200 and full byte count. The native curl 8.23.0 build uses GnuTLS/ngtcp2 and passes the HTTP/3 smoke test in `artifacts/http3-smoke.txt`; the evaluation CSV, not this smoke result, supplies performance observations.

Application throughput is fixture bytes divided by total response time, converted to decimal Mbit/s in figures. TCP iperf sender and receiver throughput remain separate from application throughput. UDP iperf defaults to 10 Mbit/s offered load over five seconds, with receiver-reported loss, jitter and throughput. Its control connection uses TCP: guest denial at the control stage is not 100% UDP data loss. HTTP/80 controls follow no redirect and are excluded from fixture timing/throughput charts.

The generator uses the explicit `evaluation.py` schema and unit multipliers instead of guessing CSV semantics. It rejects unknown statuses, invalid/non-finite or negative metric values, and missing grouping fields. Summary statistics report sample count, mean, median, minimum, maximum, and sample standard deviation for successful measurements in expected-allow groups. Outcome charts separate authorized connection success from expected-deny nonresponse. Figures show individual measured observations; no missing values are imputed. These descriptive summaries make no significance or causality claim.

## Troubleshooting the original failure

The original failure was a pre-router Docker bridge-path drop. Observations included TCP SYN/retry packets in the client capture, empty router and web captures for the corresponding attempt, correct routes, and successful local Caddy HTTP/2 service access. `artifacts/diagnosis/host-evidence.txt` records bridge netfilter enabled and the host `DOCKER-ISOLATION-STAGE-1` rule matching `! -d 10.10.10.0/24 -i <lab bridge> DROP`; its counter increased from 46 to 48 during one failed curl attempt while router forwarding counters remained zero. The host-counter change locates the observed drop before the lab router rather than at the application server.

The repair replaced `internal: true` on all four lab networks with bridge driver options `com.docker.network.bridge.inhibit_ipv4: "true"` and `com.docker.network.bridge.enable_ip_masquerade: "false"`, and removed the router's default route in its entrypoint [S3; router entrypoint]. Only lab networks/containers were recreated and only the router image rebuilt for the routing repair. Router forwarding policy was not weakened: default DROP and guest denial remained unchanged [S4]. Post-fix captures in `artifacts/diagnosis-20261209T035405Z` show the successful handshake at client, router, and web capture points.

The initial post-fix smoke run still skipped HTTP/3 on the stock client. After replacing that client, the smoke test passed with no protocol skips (`artifacts/http3-smoke.txt`). Empty captures alone are inconclusive without checked interfaces, filters, time windows, and capture health; the host-rule counter and positive service control provide independent corroboration. A capture startup race was subsequently corrected in `diagnose.py`, and the final demo uses synchronized capture startup. This limitation qualifies interpretation of the original empty captures without negating the independent host-counter evidence. The runtime verification section provides the final command and enforcement evidence.

The changed networking has a narrower threat model: a configured, routed teaching lab, not a security boundary against a Docker host administrator or a compromised endpoint with NET_ADMIN capability that can manipulate routes. `artifacts/diagnosis/fix-invariants.txt` records no host bridge IPv4 address, no router default route, and no outbound masquerade for the lab subnets. Docker retains host-local-source-to-bridge masquerade rules: this is not a claim that all NAT rules are absent. Those invariants are not equivalent to `internal: true` isolation. The repair restores the intended routed experiment while changing host-side isolation semantics.

Failed pre-fix attempts are troubleshooting evidence, not measurements of firewall overhead. Their original timestamps and workspace provenance remain separate from the identified post-fix evaluation run.

## Reconciling the unavailable VM environment

Logan's four VirtualBox definitions reference `IT-Client.vdi`, `Guest-Client.vdi`, `Web-Server.vdi`, and `OPNsense-ROuter.vdi`; none were supplied in the assessed trees. Installer references are Windows/amd64-oriented, and there is no complete guest provisioning recipe. Hardware definitions alone cannot reproduce installed guests. The declared memory total is 8.5 GiB before host overhead [S2].

The VM router's guest-facing adapter joins `intnet-guest`, but its XML opt2 address is `10.10.30.1/24`, conflicting with the proposal/Docker guest subnet `.40` and occupying the intended management subnet. There is no separate management interface in that configuration. Its newer firewall section contains broad IPv4/IPv6 LAN-to-any passes even though the legacy filter section is empty. It is not equivalent to the Docker segmented policy. VLAN definitions are empty and no Open vSwitch trunk is supplied [S2].

To resume the proposed VM track, obtain the four disk payloads or a documented clean-build recipe; confirm host compatibility; agree on three versus four segments; resolve guest addressing; provision endpoints and routes; translate and inspect the policy matrix; then repeat the same positive and negative controls and measurements. Do not transfer Docker timing values into a VM result table.

The appliance export contains credentials/key material. Deliverables should refer to a sanitized configuration and fresh lab credentials rather than reproduce those bytes. This report cites the assessment and does not embed that export [S2].

## Limitations and interpretation

The local container experiment shares host resources and a virtualization/networking substrate. Scheduling, startup, background load, bridge behavior, and capture overhead can affect results. Short static responses used by connectivity smoke tests and the demonstration are distinct from the 8 MiB payload used for HTTP performance evaluation. Neither workload establishes general production application performance. Sequential policy runs can confound policy with temporal host load.

Absence of VM disks prevents runtime validation of the proposed VirtualBox/OPNsense deployment. Unit-test success establishes behavior of the tested code paths, not packet forwarding or security effectiveness. Source-declared rules establish intended configuration, not observed enforcement. Failed or unsupported HTTP/3 tests cannot support claims about QUIC performance. Missing loss data cannot be inferred from TCP retransmits or successful requests.

All result tables and plots derive from the identified evaluation CSV. Numerical findings retain successes, nonresponses, errors, skips, sample sizes, and protocol distinctions. Completion decisions are recorded with the runtime verification evidence.

## Reproducer and demonstration sequence

1. Open the Developer `project/` workspace and identify the final source revision, source manifest, active compose project, and experiment directory.
2. Show the source-defined architecture and explain how it differs from the proposal and unavailable VM track.
3. Inspect service readiness, endpoint routes, router policy, and negotiated protocol support using the current README and diagnostic commands.
4. Demonstrate an authorized positive control, then a guest negative control with synchronized captures and rule counters. Explain why a timeout alone is insufficient.
5. Compare baseline, segmented, and block-QUIC scenarios. Demonstrate verified HTTP/3 only if available; otherwise show the recorded skip/failure and state the gap.
6. Show raw trial records, metric units, capture timestamps, and the summary calculations. Distinguish application response time, throughput, and packet loss.
7. Rebuild the report locally from the exact CSV, mapping, and runtime update. Check the build manifest's SHA-256 hashes against the inputs.
8. Close with the original fault, repair evidence, remaining VM tasks, and limitations. A successful document build is not a successful network experiment.

For a new exclusively controlled lab run, the evaluator entry point is `python3 evaluation.py --fixture-path /payload.bin`; it changes policies serially and restores segmented policy when finished. Do not run it concurrently with the demonstration or another evaluator. Use the verified repair transcript for setup and `demo.py` for the separately prepared demonstration.

The local document command is `.venv-deliverables/bin/python build_deliverables.py --csv artifacts/<completed-evaluation>/results.csv --runtime-update <verified-runtime-update.md> --out deliverables`. Installation and rebuild instructions are in `docs/BUILD.md`, with installed direct dependency versions pinned in `requirements-deliverables.txt`. The adjacent `metadata.json` and completed `results.json` identify the run. Classification distinguishes connected application stalls from denied connections; the runtime verification section records final offline revalidation. The output directory is new or empty; input hashes and dependency versions are captured in `build-manifest.json`. All rendering is local.

## Proposal completion status

Completion decisions and final verification are recorded in the runtime verification section. The Docker implementation and measurements remain separate from the unavailable VM deployment. The source assessment establishes missing VM disks and addressing/policy reconciliation work [S2]; generating this report does not establish VM completion or visual verification of the deliverables.

## References

[S1] Team proposal, `docs/project-proposal.pdf`, all five pages. SHA-256 `48d9ca5ccee70f3754b168e354d1cd44b579f4b1ebb4f9994b44cb067d00d2d6`. Page 1 roles; page 2 architecture; pages 2–3 methods; pages 3–4 risks; page 4 metrics; page 5 deliverables.

[S2] `docs/branch-assessment.md`, project copy of the read-only assessment dated 2026-12-08, including immutable branch references, full source inventory, VM dependencies, policy differences, and proposal reconciliation.

[S3] `compose.yaml`, source-defined Docker services, addressing, and bridge topology. Actual final file digest is captured during generation.

[S4] `router/scripts/set-policy.sh`, source-defined firewall policies. Actual final file digest is captured during generation.

[S5] `docs/snapshot-manifest.json`, project-local copy of verified initial source snapshot provenance.


## Build and dataset provenance

Built at 2026-12-09T04:13:57.933543+00:00 (UTC). Dataset: `results.csv`; SHA-256 `f6dff51a764e5d8eb0a311e097837a5cfd1525905662e43ceced0c80cdbff7dd`; 222 rows. Full input paths and hashes are in build-manifest.json. Build time is not experiment time.

Evaluation started: 2026-12-09T03:55:54.918649+00:00; finished: 2026-12-09T04:05:06.829193+00:00. Evaluator overall pass: True. Configuration: `{"allowed_trials": 5, "capture_helper": null, "denied_trials": 3, "fixture_bytes": 8388608, "fixture_path": "/payload.bin", "http_timeout": 15, "iperf_seconds": 5, "udp_bitrate": "10M"}`.

## Runtime verification and completion status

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

## Observed connection outcomes

Success/failure describe connection outcomes. Failure in an expected-deny row is observed nonresponse, not independently proven firewall enforcement. Execution errors are separate and remain in the attempted denominator.

| policy | source | protocol | expected | success | failure | error | skipped | attempted | success_pct |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | guest-client | http1.1 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| baseline | guest-client | http2 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| baseline | guest-client | http3 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| baseline | guest-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| baseline | guest-client | iperf_tcp | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| baseline | guest-client | iperf_udp | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| baseline | it-client | http1.1 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | it-client | http2 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | it-client | http3 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | it-client | http80 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | it-client | iperf_tcp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | it-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | management-client | http1.1 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | management-client | http2 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | management-client | http3 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | management-client | http80 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | management-client | iperf_tcp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| baseline | management-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | guest-client | http1.1 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | guest-client | http2 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | guest-client | http3 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | guest-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | guest-client | iperf_tcp | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | guest-client | iperf_udp | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | it-client | http1.1 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | it-client | http2 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | it-client | http3 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | it-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | it-client | iperf_tcp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | it-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | management-client | http1.1 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | management-client | http2 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | management-client | http3 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | management-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| block-quic | management-client | iperf_tcp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| block-quic | management-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | guest-client | http1.1 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | guest-client | http2 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | guest-client | http3 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | guest-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | guest-client | iperf_tcp | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | guest-client | iperf_udp | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | it-client | http1.1 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | it-client | http2 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | it-client | http3 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | it-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | it-client | iperf_tcp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | it-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | management-client | http1.1 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | management-client | http2 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | management-client | http3 | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | management-client | http80 | deny | 0 | 3 | 0 | 0 | 3 | 0 |
| segmented | management-client | iperf_tcp | allow | 5 | 0 | 0 | 0 | 5 | 100 |
| segmented | management-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 5 | 100 |

## Fresh-connection TTFB (ms)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | http1.1 | allow | 5 | 3.217 | 2.152 | 1.994 | 7.696 | 2.506 |
| baseline | it-client | http2 | allow | 5 | 2.214 | 2.062 | 2.022 | 2.548 | 0.2384 |
| baseline | it-client | http3 | allow | 5 | 2.571 | 2.582 | 2.195 | 2.895 | 0.272 |
| baseline | management-client | http1.1 | allow | 5 | 1.966 | 1.657 | 1.561 | 3.282 | 0.7394 |
| baseline | management-client | http2 | allow | 5 | 1.951 | 1.908 | 1.77 | 2.172 | 0.1875 |
| baseline | management-client | http3 | allow | 5 | 2.036 | 2.028 | 1.938 | 2.23 | 0.1185 |
| block-quic | it-client | http1.1 | allow | 5 | 1.921 | 1.755 | 1.64 | 2.693 | 0.4346 |
| block-quic | it-client | http2 | allow | 5 | 2.296 | 2.13 | 2.018 | 2.627 | 0.2974 |
| block-quic | management-client | http1.1 | allow | 5 | 2.217 | 2.098 | 1.863 | 2.916 | 0.4132 |
| block-quic | management-client | http2 | allow | 5 | 2.136 | 2.076 | 2.046 | 2.248 | 0.09707 |
| segmented | it-client | http1.1 | allow | 5 | 2.349 | 2.012 | 1.774 | 3.924 | 0.8873 |
| segmented | it-client | http2 | allow | 5 | 2.349 | 2.146 | 1.715 | 3.749 | 0.8056 |
| segmented | it-client | http3 | allow | 5 | 2.368 | 2.352 | 2.167 | 2.517 | 0.1393 |
| segmented | management-client | http1.1 | allow | 5 | 2.489 | 2.036 | 2.028 | 3.282 | 0.6314 |
| segmented | management-client | http2 | allow | 5 | 2.544 | 2.352 | 2.18 | 3.499 | 0.5485 |
| segmented | management-client | http3 | allow | 5 | 4.036 | 3.196 | 2.235 | 8.388 | 2.529 |

## Full fixture completion time (ms)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | http1.1 | allow | 5 | 17.11 | 15.81 | 14.9 | 22.95 | 3.308 |
| baseline | it-client | http2 | allow | 5 | 16.11 | 16.3 | 15.36 | 16.51 | 0.4682 |
| baseline | it-client | http3 | allow | 5 | 20.01 | 19.27 | 18.89 | 21.95 | 1.316 |
| baseline | management-client | http1.1 | allow | 5 | 13.15 | 12.29 | 12.09 | 16.43 | 1.846 |
| baseline | management-client | http2 | allow | 5 | 14.98 | 14.14 | 13.02 | 19.84 | 2.758 |
| baseline | management-client | http3 | allow | 5 | 18.47 | 17.99 | 17.33 | 21.33 | 1.625 |
| block-quic | it-client | http1.1 | allow | 5 | 13.92 | 13.61 | 12.26 | 17.21 | 1.976 |
| block-quic | it-client | http2 | allow | 5 | 16.32 | 16.07 | 15.72 | 17.37 | 0.6329 |
| block-quic | management-client | http1.1 | allow | 5 | 15.74 | 15.55 | 14.76 | 17.89 | 1.25 |
| block-quic | management-client | http2 | allow | 5 | 16.76 | 16.97 | 15.93 | 17.44 | 0.6936 |
| segmented | it-client | http1.1 | allow | 5 | 15.32 | 15.02 | 13.69 | 16.87 | 1.459 |
| segmented | it-client | http2 | allow | 5 | 15.7 | 15.65 | 13.91 | 18.15 | 1.851 |
| segmented | it-client | http3 | allow | 5 | 25.94 | 21.31 | 18.63 | 48.2 | 12.51 |
| segmented | management-client | http1.1 | allow | 5 | 16.67 | 16.72 | 15.01 | 18.79 | 1.586 |
| segmented | management-client | http2 | allow | 5 | 18.07 | 18.4 | 16.35 | 19.5 | 1.164 |
| segmented | management-client | http3 | allow | 5 | 26.24 | 24.27 | 21.01 | 37.88 | 6.762 |

## Application throughput (Mbit/s)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | http1.1 | allow | 5 | 4020 | 4246 | 2924 | 4504 | 629.6 |
| baseline | it-client | http2 | allow | 5 | 4169 | 4117 | 4064 | 4368 | 124 |
| baseline | it-client | http3 | allow | 5 | 3366 | 3483 | 3058 | 3553 | 213.5 |
| baseline | management-client | http1.1 | allow | 5 | 5172 | 5460 | 4085 | 5553 | 615.7 |
| baseline | management-client | http2 | allow | 5 | 4582 | 4745 | 3383 | 5155 | 691.8 |
| baseline | management-client | http3 | allow | 5 | 3653 | 3730 | 3146 | 3873 | 290.4 |
| block-quic | it-client | http1.1 | allow | 5 | 4893 | 4931 | 3899 | 5472 | 622.3 |
| block-quic | it-client | http2 | allow | 5 | 4116 | 4176 | 3864 | 4269 | 154.6 |
| block-quic | management-client | http1.1 | allow | 5 | 4283 | 4315 | 3752 | 4546 | 314.5 |
| block-quic | management-client | http2 | allow | 5 | 4009 | 3954 | 3848 | 4213 | 167.6 |
| segmented | it-client | http1.1 | allow | 5 | 4413 | 4468 | 3979 | 4902 | 417.7 |
| segmented | it-client | http2 | allow | 5 | 4322 | 4289 | 3698 | 4824 | 501.9 |
| segmented | it-client | http3 | allow | 5 | 2924 | 3149 | 1392 | 3603 | 881.4 |
| segmented | management-client | http1.1 | allow | 5 | 4054 | 4013 | 3572 | 4471 | 381.4 |
| segmented | management-client | http2 | allow | 5 | 3727 | 3648 | 3441 | 4104 | 246.7 |
| segmented | management-client | http3 | allow | 5 | 2670 | 2765 | 1771 | 3195 | 551.1 |

## TCP iperf receiver throughput (Mbit/s)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | iperf_tcp | allow | 5 | 7.825e+04 | 7.848e+04 | 7.573e+04 | 8.007e+04 | 1753 |
| baseline | management-client | iperf_tcp | allow | 5 | 7.804e+04 | 7.775e+04 | 7.714e+04 | 7.888e+04 | 791.1 |
| block-quic | it-client | iperf_tcp | allow | 5 | 7.902e+04 | 7.866e+04 | 7.794e+04 | 8.049e+04 | 1018 |
| block-quic | management-client | iperf_tcp | allow | 5 | 7.893e+04 | 7.904e+04 | 7.76e+04 | 7.993e+04 | 903.1 |
| segmented | it-client | iperf_tcp | allow | 5 | 7.743e+04 | 7.94e+04 | 7.171e+04 | 7.982e+04 | 3467 |
| segmented | management-client | iperf_tcp | allow | 5 | 7.89e+04 | 7.927e+04 | 7.705e+04 | 8.001e+04 | 1210 |

## TCP iperf sender throughput (Mbit/s)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | iperf_tcp | allow | 5 | 7.825e+04 | 7.848e+04 | 7.573e+04 | 8.007e+04 | 1754 |
| baseline | management-client | iperf_tcp | allow | 5 | 7.804e+04 | 7.777e+04 | 7.714e+04 | 7.888e+04 | 789.7 |
| block-quic | it-client | iperf_tcp | allow | 5 | 7.902e+04 | 7.866e+04 | 7.794e+04 | 8.049e+04 | 1018 |
| block-quic | management-client | iperf_tcp | allow | 5 | 7.893e+04 | 7.904e+04 | 7.76e+04 | 7.993e+04 | 902.2 |
| segmented | it-client | iperf_tcp | allow | 5 | 7.743e+04 | 7.94e+04 | 7.172e+04 | 7.982e+04 | 3469 |
| segmented | management-client | iperf_tcp | allow | 5 | 7.89e+04 | 7.927e+04 | 7.705e+04 | 8.001e+04 | 1210 |

## UDP receiver packet loss (%)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 0 | 0 |
| baseline | management-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 0 | 0 |
| block-quic | it-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 0 | 0 |
| block-quic | management-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 0 | 0 |
| segmented | it-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 0 | 0 |
| segmented | management-client | iperf_udp | allow | 5 | 0 | 0 | 0 | 0 | 0 |

## UDP receiver jitter (ms)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | iperf_udp | allow | 5 | 0.1002 | 0.04337 | 0.01765 | 0.3598 | 0.1456 |
| baseline | management-client | iperf_udp | allow | 5 | 0.05993 | 0.06474 | 0.0251 | 0.1088 | 0.03268 |
| block-quic | it-client | iperf_udp | allow | 5 | 0.0373 | 0.0362 | 0.03363 | 0.04523 | 0.004613 |
| block-quic | management-client | iperf_udp | allow | 5 | 0.09616 | 0.04117 | 0.02731 | 0.3204 | 0.126 |
| segmented | it-client | iperf_udp | allow | 5 | 0.03404 | 0.0337 | 0.02872 | 0.03889 | 0.00458 |
| segmented | management-client | iperf_udp | allow | 5 | 0.03555 | 0.03905 | 0.02337 | 0.04176 | 0.007709 |

## UDP receiver throughput (Mbit/s)

Successful observations only; N/A denotes unavailable data, not zero.

| policy | source | protocol | expected | n | mean | median | min | max | sample_sd |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| baseline | it-client | iperf_udp | allow | 5 | 9.999 | 9.999 | 9.999 | 10 | 0.0005187 |
| baseline | management-client | iperf_udp | allow | 5 | 9.999 | 9.999 | 9.999 | 10 | 0.0004405 |
| block-quic | it-client | iperf_udp | allow | 5 | 9.999 | 9.998 | 9.997 | 10 | 0.0009874 |
| block-quic | management-client | iperf_udp | allow | 5 | 10 | 9.999 | 9.999 | 10 | 0.001189 |
| segmented | it-client | iperf_udp | allow | 5 | 10 | 10 | 9.998 | 10 | 0.001181 |
| segmented | management-client | iperf_udp | allow | 5 | 9.999 | 9.999 | 9.998 | 10 | 0.001009 |

## Figures

Source-defined topology: [architecture.svg](architecture.svg).

![Fresh-connection TTFB](metric-01.png)

![Full fixture completion time](metric-02.png)

![Application throughput](metric-03.png)

![TCP iperf receiver throughput](metric-04.png)

![TCP iperf sender throughput](metric-05.png)

![UDP receiver packet loss](metric-06.png)

![UDP receiver jitter](metric-07.png)

![UDP receiver throughput](metric-08.png)

![Authorized connection success: it-client](outcomes-allow-it-client.png)

![Authorized connection success: management-client](outcomes-allow-management-client.png)

![Expected-deny network nonresponse: guest-client](outcomes-deny-guest-client.png)

![Expected-deny network nonresponse: it-client](outcomes-deny-it-client.png)

![Expected-deny network nonresponse: management-client](outcomes-deny-management-client.png)