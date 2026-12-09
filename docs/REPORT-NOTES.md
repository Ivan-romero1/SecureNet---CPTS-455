# Enterprise Network Segmentation, Firewall Automation, and QUIC Security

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
