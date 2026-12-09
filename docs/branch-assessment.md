# SecureNet branch and deliverable assessment

Inspection date: 2026-12-08. Repository: `upstream/`; preserved user code: `local-snapshot/`, both under `/Users/warrenchristian/Developer/securenet-2026-12-08/`.

## Executive finding

The preserved local snapshot is byte-for-byte identical to the checked-out `main` files (recursive comparison excluding `.git` produced no differences). Ivan's branch adds two unit-test cases and formatting, not additional firewall implementation or VM evidence. Logan's branch contains useful VM hardware/network definitions and an OPNsense configuration, but **none of the four referenced virtual disks**. It cannot reconstruct the installed guests from the supplied files alone. Its guest subnet also conflicts with the proposal and Docker addressing. No grading rubric, final report, slides, captures, screenshots, or measured results were found in the inspected branch tips or local snapshot.

This was a read-only source assessment: no checkout changes, Docker commands, guest boot, package installation, or GitHub writes. Only this report was created. Runtime correctness and external host compatibility were not tested.

## Immutable references and scope

| Branch/ref inspected | Commit |
|---|---|
| `main` = `origin/main` | `ee93617c2d3840ab90144b89e2c34a69396bbbbe` |
| `origin/ivan-firewall-verification` | `3013022ed01373415f4283be8f8bc517c0da5a51` |
| `origin/VM-Architecture(Logan-Pooran)` | `0237bfa6b8dcd2ce4dc2ab75b721053d2285ff3e` |

Ivan's parent is main's tip. Logan's parent is `ba88febf48cbbf8dcbd3424c48e89ff149bc2762` (“Router/Firewall Configuration V1”). Main and Logan descend separately from `80db59a88e4e19d471f176fa86c3929d1a8bf811` (initial commit); the VM branch is not an additive update atop the Docker scaffolding.

All tracked files at the three tips were inspected, deduplicating identical Git blobs. The full five-page proposal, including the architecture image on page 2, was read. All local-snapshot paths were enumerated and compared to main. Line references below are within the named source file at its respective tip.

Proposal SHA-256: `48d9ca5ccee70f3754b168e354d1cd44b579f4b1ebb4f9994b44cb067d00d2d6`; Git blob `3c5ca32be2c6b27257296614cedb7d1fbf0006a3`.

### Complete file inventory

Main and Ivan each have these 23 files; only `test_lab.py` differs:

```text
.env.example
.gitattributes
.gitignore
README.md
artifacts/.gitkeep
caddy/Caddyfile
caddy/Dockerfile
caddy/scripts/server-entrypoint.sh
caddy/site/index.html
capture/Dockerfile
client/Dockerfile
client/scripts/client-entrypoint.sh
compose.opnsense.yaml
compose.yaml
docs/project-proposal.pdf
lab.py
router/Dockerfile
router/scripts/router-entrypoint.sh
router/scripts/server-entrypoint.sh
router/scripts/set-policy.sh
server/Dockerfile
server/scripts/server-entrypoint.sh
test_lab.py
```

Logan has exactly six files:

```text
Guest-Client.vbox
IT-Client.vbox
OPNsense-ROuter.vbox
README.md
Web-Server.vbox
opnsense-config.xml
```

Local snapshot contains the same 23 paths and bytes as main, without repository metadata. No separate architecture document exists beyond the proposal image and configuration files.

## Main / preserved local implementation

- `compose.yaml:17–25,108–132` defines four internal bridges: IT `10.10.10.0/24`, server `10.10.20.0/24`, management `10.10.30.0/24`, guest `10.10.40.0/24`; router addresses end in `.1`, bridge gateways in `.254`. Endpoints are IT `.10.10`, management `.30.10`, guest `.40.10`, web `.20.10`, iperf `.20.11`.
- Six normal services are router, web, iperf, IT client, management client, guest client; optional capture shares router networking (`compose.yaml:97–106`). No external test-client/WAN service or tagged trunk is configured.
- `router/scripts/set-policy.sh:8–47` applies default-drop forwarding, interface/source anti-spoof rules, established/related acceptance, guest input drop, and three policies. Baseline allows IT/management to server subnet; segmented permits TCP/UDP 443 to web and TCP/UDP 5201 to iperf; block-quic omits UDP/443. Guest remains denied even in baseline.
- `router/scripts/router-entrypoint.sh` identifies interfaces by addresses and applies policy. Client and active server entrypoints replace default routes. `router/scripts/server-entrypoint.sh` is an additional route helper not selected by the compose service commands.
- `caddy/Caddyfile` contains a private-TLS static site for `web.lab`; the fixture is one plain-text line. Dockerfiles specify Alpine 3.21 and `caddy:2-alpine`, with runtime packages for routing, iptables, conntrack, curl, iperf3, ping/DNS tools, and tcpdump. These are source-declared dependencies, not verified installed versions.
- `lab.py:124–185` implements live smoke probes for IT/management HTTPS, guest denial, IT/guest iperf, rule counters, and block-quic policy. HTTP/3 testing is conditional on client feature/help output, then requires negotiated version 3. A QUIC skip is explicitly not a pass.
- `lab.py:188–226` records exploratory TCP HTTPS total-response timing, TCP iperf sender/receiver throughput and retransmits, tool versions, and forwarding rules. It does not implement repeated statistical trials, QUIC measurements, packet-loss measurements, plotting, or a full before/after comparison. `blocked_or_failed` conflates failures in measurement output.
- `README.md:3–16,150–167,243–249,285–294` explicitly distinguishes scaffolding from the proposal: bridges are not tagged VLANs; Linux router is not OPNsense; stock client may lack HTTP/3; measurements are incomplete.
- `compose.opnsense.yaml:3–12` is a separate evaluation with a required image variable, `linux/amd64`, NET_ADMIN, and loopback GUI port 10443. It does not connect to the lab networks or import Logan's XML. `.env.example` contains an unresolved reviewed-tag placeholder. No persistence volume is declared.
- `.gitattributes` sets text line endings; `.gitignore` excludes `.env`, generated artifacts, `opnsense-data/`, and bytecode. `artifacts/.gitkeep` is empty. Thus no tracked experiment evidence exists; no untracked experiment evidence exists in the preserved snapshot either.

### Ivan delta

`git diff main origin/ivan-firewall-verification` changes only `test_lab.py`: 183 insertions, 36 deletions, largely spacing/section headings. The two new cases are `test_firewall_rejects_wrong_destination` and `test_firewall_rejects_drop_action`, both testing `lab.has_forward_permit` with supplied rule strings. Existing subprocess/probe/readiness/HTTP3/CLI tests remain. These are useful parser unit checks, **not live firewall verification results**, and do not verify OPNsense policy. No production code, runtime dependency, or architecture changes.

## Logan VM assets and missing dependencies

All four `.vbox` headers identify VirtualBox 7.2.2, `version="1.19-windows"`; guests are declared `Ubuntu_64` or `FreeBSD_64`. The references to amd64 installer filenames and 64-bit machine settings are evidence of the intended source environment, not proof that these assets can run on this inspection host.

| Definition | Declared RAM / CPU | Active networking | Missing disk |
|---|---|---|---|
| `IT-Client.vbox` | 1536 MB / 2 | slot 0 `intnet-it` | `IT-Client.vdi` |
| `Web-Server.vbox` | 1536 MB / 2 | slot 0 `intnet-server` | `Web-Server.vdi` |
| `Guest-Client.vbox` | 1536 MB / 2 | slot 0 `intnet-guest` | `Guest-Client.vdi` |
| `OPNsense-ROuter.vbox` | 4096 MB / CPU count not explicitly given | slot 0 NAT; 1 IT; 2 server; 3 guest | `OPNsense-ROuter.vdi` |

Total explicitly allocated RAM: 8704 MB (8.5 GiB), before host overhead. Evidence: each definition's `Memory`, `CPU`, `Network`, `MediaRegistry`, and `StorageControllers` elements; disk references are line 14 in all four files.

Disk UUIDs:

- Guest: `11e9299a-78f2-4074-91e3-447fab3ac2d4`
- IT: `260a90a2-095a-46fc-890f-ae40057f1d98`
- Web: `eaf4d72e-4f21-4a86-bff5-af82c820488e`
- Router: `e108cc82-7c9d-4ad1-9018-275784bd8405`

No VDI, VMDK, QCOW2, OVA/OVF, ISO, snapshot, guest provisioning script, or guest package manifest appears in any inspected tree or local snapshot. The `.vbox` files are reusable hardware/network templates, not installed OS payloads.

`IT-Client.vbox:17` registers `C:/Users/logan/Downloads/ubuntu-26.04.1-live-server-amd64.iso`; `OPNsense-ROuter.vbox:17` registers `C:/Users/logan/Downloads/OPNsense-26.7-dvd-amd64.iso/OPNsense-26.7-dvd-amd64.iso`. Neither file is supplied. Their DVD attachment elements are empty, so these are registry references rather than proof that an ISO is mounted or needed for normal boot with an existing disk.

Router NAT configuration (`OPNsense-ROuter.vbox:40–64`) declares host `127.0.0.1:2222` forwarding to guest port 22 and the three internal networks. XML `system/ssh` contains only an admins group (`opnsense-config.xml:57–59`), so the forwarding entry alone does not establish functioning SSH access. Client definitions set promiscuous mode AllowAll and Intel 82540EM; all definitions include USB OHCI/EHCI and Windows audio settings. Actual host/software compatibility remains to be checked before reuse.

### OPNsense configuration: reusable topology, incomplete security policy

`opnsense-config.xml` is 933 lines / 37,590 bytes (Git blob `4da55776fbc97de7b5bc25eea7c859b1e8d8c112`).

- Interfaces (`70–130`): WAN `le0` DHCP/DHCP6; LAN `le1` = `10.10.10.1/24`; opt1 `le2` = `10.10.20.1/24`; opt2 `le3` = **`10.10.30.1/24`**. Mapping router adapter order to these interfaces is the intended configuration, not runtime-confirmed detection.
- **Addressing mismatch:** router adapter slot 3 joins `intnet-guest`, but XML opt2 is `.30`, the proposal/main management subnet. Proposal guest is `.40`. There is no separate management VM/interface and no `.40` interface in this XML. Decide whether to preserve the three-segment VM topology or restore the proposed four-segment topology before adapting tests.
- DHCP (`131–184`): enabled dnsmasq has `interface=lan`, while ranges are declared for opt1 `.20.100–200`, opt2 `.30.100–200`, and LAN `.10.100–200`. This discrepancy requires runtime/configuration validation; the file alone does not establish working DHCP on opt1/opt2.
- NAT outbound mode is automatic (`185–189`). Legacy `<filter>` is empty, **but the new firewall rules section is not**: `OPNsense/Firewall/Filter/rules` (`198–313`) has two enabled quick pass rules from LAN to any, IPv4 and IPv6, any protocol, no port restrictions, log=0. Do not mistake the empty legacy element for absence of all firewall rules.
- No explicit project allow/deny matrix, guest logging rule, limited HTTPS/iperf rules, or QUIC-block scenario is present. The broad LAN permissions differ materially from Docker segmented policy. Effective generated/default rules cannot be inferred fully without inspecting the running appliance.
- `<vlans>` is empty (`923`), as are bridge/static-route definitions near the end. No Open vSwitch or 802.1Q trunk configuration is supplied. These are separate untagged internal networks.
- No endpoint static addresses, guest routes, Caddy site/config, installed HTTP/3 client, iperf service, or capture procedure is present on this branch. Guest contents may exist on Logan's missing disks, but are not established by repository evidence.
- Actual sensitive material is present: root password hash at line 29 and web-GUI certificate/private-key material at lines 929/931. This report does not reproduce those values. Obtain a sanitized reusable configuration and fresh lab credentials/key material rather than publishing or copying those values into deliverables.
- Branch README is only a title and one descriptive sentence: no VM installation/import or configuration-restoration instructions.

## Proposal, architecture, and requirements

Source: `docs/project-proposal.pdf`, all five pages. This is an initial team proposal, **not an instructor grading rubric**. No separate scoring rubric, point weights, mandatory report format, presentation length, or submission-system instructions were found.

### Scope and architecture

- Page 1 title: “Enterprise Network Segmentation, Firewall Automation, and QUIC Security.” Short description calls for three isolated virtual networks using VMs, Linux, Wireshark, firewall policies, and HTTP/HTTP3 observations.
- Page 2 objective: isolated IT, server, guest VLANs; required traffic allowed and unauthorized traffic blocked; HTTPS and QUIC/HTTP3 effects examined.
- Page 2 diagram is richer than that prose: simulated external network/test client → OPNsense VM firewall → Open vSwitch 802.1Q trunk → IT VLAN 10 `10.10.10.0/24`, server VLAN 20 `10.10.20.0/24`, management VLAN 30 `10.10.30.0/24`, guest VLAN 40 `10.10.40.0/24`, with a separate dotted management-direct connection.
- Pages 2–3 methodology: VirtualBox Linux VMs, subnets, OPNsense firewall policies, allowed/blocked QUIC and TCP scenarios, before/after firewall performance comparison. The departmental list is illustrative and broader than the objective.
- Page 3 tools: VirtualBox, OPNsense, Wireshark, possibly Caddy, ping, iperf3, curl, and Python automation if time permits.
- Page 3 success: functioning segmented virtual enterprise network, correct authorized/unauthorized behavior, QUIC/TCP generation and analysis, meaningful performance data.
- Pages 3–4 risks: VM setup/connectivity, firewall misconfiguration, QUIC compatibility, limited resources. Proposed mitigations include isolated VM verification, incremental rule testing, early compatibility verification/TCP fallback, and simplified architecture if resources demand it. A fallback is not evidence that QUIC experiments were completed.
- Page 4 metrics: connection success rates, latency, throughput, packet loss; authorized/unauthorized policy effectiveness; TCP HTTPS versus HTTP/3 QUIC performance.

### Roles

Page 1 assigns Logan Pooran VM setup/subnets/routing/connectivity; Ivan Romero firewall/segmentation/QUIC-TCP testing/traffic analysis; Warren Christian capture analysis/performance/troubleshooting/evaluation.

### Milestones in the proposal

| Date (2026) | Planned milestone |
|---|---|
| Oct 20 | Environment, VirtualBox, software, Linux VMs |
| Nov 5 | Connectivity, segments, firewall policies |
| Nov 15 | Begin QUIC/TCP testing |
| Nov 20 | Preliminary results and midterm check-in |
| Dec 5 | Additional experiments, refinement, analysis |
| Dec 13 | Complete final report, slides, technical demonstration |
| Dec 18 | Submit all final deliverables |

These are proposal target dates, not independently verified course deadlines.

### Deliverable readiness against page 5

| Expected deliverable | Evidence / gap |
|---|---|
| Functioning virtual enterprise network with multiple segments | Docker scaffolding exists; VM definitions exist but disks are missing; functioning VM lab unverified |
| Configured firewall rules/security policies | Docker script exists; OPNsense export only broad LAN defaults, not equivalent project policies |
| QUIC and TCP testing results | Probe code exists; no actual results in inspected files; HTTP3 optional/skip path |
| Latency, throughput, packet-loss measurements | Partial TCP measurement code; no saved measurements; packet loss/QUIC gaps |
| Graphs, tables, captures, experimental screenshots | No experimental assets; proposal diagram and setup tables are not results |
| Architecture diagram and configuration files | Proposal diagram, compose, four VM definitions, XML; reconcile topology/addressing discrepancies |
| Developed scripts and setup README | Main provides Docker scripts/guide; no VM reproducibility guide |
| Final project report | Absent |
| Final presentation slides and technical demo | Slides/demo evidence absent |

## Practical handoff priorities

1. Ask Logan for all four disk payloads or a documented clean-build recipe, exact installed package versions, endpoint addressing, and sanitized appliance export. Confirm a compatible execution host; do not assume the Windows/amd64-oriented definitions are portable unchanged.
2. Agree on the authoritative topology: original four VLANs/trunk plus management/external path, or explicitly documented three-network simplification. Resolve guest `.30` versus `.40` before experiments.
3. Define and implement the VM policy matrix and protocol scenarios. Preserve the distinction between Docker results, VM results, unit tests, and source declarations.
4. Establish real negotiated HTTP/3 capability and collect paired TCP/QUIC allowed/blocked and before/after evidence, including success rates, latency, throughput, and packet loss. Save versions/configurations and distinguish timeout failures from proven firewall drops.
5. Produce result graphs/tables/captures/screenshots, reproducible VM instructions, final report/slides/demo; obtain the actual course rubric and final submission instructions from the team/instructor.

No code or Docker changes were made as part of this assessment.
