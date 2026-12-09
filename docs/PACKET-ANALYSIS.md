# Offline Wireshark packet evidence

Run from the project directory:

```sh
python3 -B analyze_packets.py
```

The script only reads completed capture files with native TShark. It does not
generate traffic, start captures, or operate Docker. Python standard-library
modules are its only Python dependencies. Default TShark:
`/Applications/Wireshark.app/Contents/MacOS/tshark`; override with `--tshark`.

Inputs are explicitly the three `artifacts/diagnosis/before-*.pcap` files and
the three captures in `artifacts/diagnosis-20261209T035405Z/`. Missing files
fail rather than silently disappearing from the comparison.

Each run creates a new `artifacts/packet-analysis-TIMESTAMP/` containing:

- One packet CSV per capture, preserving original frame numbers, timestamps,
  addresses, ports, TCP raw sequence/acknowledgment numbers and flags, QUIC
  header fields, cooked-capture interface/direction, TTL, and decoder info.
- `summary.json`: source paths, SHA-256 digests, sizes, exact decode commands,
  TShark version, stderr, frame counts, directional flow references, and
  sequence-checked TCP handshake frame triples.
- `summary.md`: human-readable flow/frame evidence and interpretation limits.

The script verifies the selected fields against installed `tshark -G fields`
and checks each source digest before/after decoding. Use completed captures;
this check is not a substitute for stopping capture first. A decode failure
can leave a partial output directory without a summary; do not use that as
a completed report.

## Verified diagnosis results

Successful analysis:
`artifacts/packet-analysis-20261209T040006.709458Z/summary.md`.
The earlier `packet-analysis-20261209T035936.455193Z` was a development run:
its CSV decoding is valid, but its TCP boolean parsing missed handshake
classification. Use the later report.

| Capture | Captured frames | Concrete evidence |
|---|---:|---|
| Original `before-it-client.pcap` | 2 | Frames 1 and 2: `10.10.10.10:39710 → 10.10.20.10:443`, SYN with raw sequence `2575189152`; frame 2 decoded as retransmission; no reverse frames |
| Original `before-router.pcap` | 0 | No packets recorded in this capture window |
| Original `before-web.pcap` | 0 | No packets recorded in this capture window |
| Post-fix `it-client.pcap` | 15 | Frames 1/2/3: SYN, SYNACK, ACK; frame 4 Client Hello; frame 6 Server Hello and encrypted records |
| Post-fix `router.pcap` | 30 | Frames 1/3/5: SYN, SYNACK, ACK; copies at 2/4/6; Client Hello at 7 and Server Hello at 11 |
| Post-fix `web.pcap` | 15 | Frames 1/2/3: same handshake; frame 4 Client Hello; frame 6 Server Hello and encrypted records |

The original client attempts did not appear in the contemporaneous router/web
captures. This supports failure before arrival at those observation points,
not a measured firewall drop rate. Correlate capture filters/windows and route
evidence in `artifacts/diagnosis/`.

After the fix, the matching TCP five-tuple and raw sequence numbers establish
the observed handshake through the router to the web endpoint, in both
directions. This is packet evidence of restored transport connectivity.
Application success belongs to `probe.txt`/curl evidence, not an inference
from encrypted payloads.

### Router duplicates are not measured retransmissions or loss

The router's `any` capture records ingress and egress: 30 captured frames
versus 15 at each endpoint. TShark labels several immediate second copies
as TCP retransmissions or duplicate ACKs. These labels do **not** establish
network loss. Inspect CSV `sll.ifindex`, `sll.pkttype`, TTL, timestamps, raw
sequence numbers, and endpoint captures. The report preserves copies and
does not compute unique-packet counts, retransmission rates, packet loss,
latency, or throughput.

## Analyze the completed policy demo

After the primary session finishes evaluation and records the demo, use its
actual final directory explicitly:

```sh
python3 -B analyze_packets.py --demo-dir artifacts/DEMO-DIRECTORY
```

Replace `DEMO-DIRECTORY` with the completed demo's path. No demo path is
automatically guessed or selected by modification time. `.pcap` and `.pcapng`
files below that directory are read recursively; an empty/missing directory
fails. Original and post-fix captures are included again for comparison.
No actual policy-demo capture was available when the diagnosis results above
were recorded, so no demo result is claimed here.

Use the demo's filenames, policy logs, curl outputs and firewall counters
to associate flows with scenarios. The analyzer groups IPv4 transport flows
by endpoints (and TCP stream), not by guessed policy names:

| Scenario | Evidence to locate in the generated report |
|---|---|
| Authorized TCP | Same-flow SYN/SYNACK/ACK frame triple with matching raw sequence acknowledgments; packets in both directions |
| Authorized QUIC | `bidirectional_quic_v1_initial=true`; Initial frame references in both directions of the UDP flow |
| Guest denial | Guest-source TCP SYN/UDP frames at router ingress; no reverse server transport frames in that flow/window; correlate absence at web and incrementing deny counter |
| Authorized QUIC blocked | IT/management UDP/443 ingress frames, no server-to-client UDP response in that flow/window; compare authorized QUIC case and block-quic counters/policy |
| TCP retained under block-quic | TCP handshake and successful curl result in the same policy scenario |

Directional `sll_host` references denote cooked packet type 0 (received for
this host), and `sll_outgoing` denotes type 4. Use interface indices/capture
placement to interpret ingress/egress; missing cooked fields in other capture
formats are not evidence of absent ingress. A reverse reset or other response
is retained explicitly and must not be described as “no response.”

QUIC v1 Initial recognition uses paired `quic.version=0x00000001` and
`quic.long.packet_type=0` values, retaining multiple occurrences for coalesced
packets. This shows QUIC version/header visibility, not HTTP/3 application
decryption or negotiated application protocol. Curl's `http_version=3`
evidence establishes negotiated HTTP/3. No TLS key log is supplied by this
script, and it does not claim to decrypt application payloads.

UDP grouping uses a five-tuple across the capture: a reused tuple or mixed
policy window can combine attempts. Keep policy scenarios in separate
captures or inspect individual timestamps/frames before making a denial
claim. Absence in a capture alone cannot distinguish filtering, missing
capture coverage, service failure, or a timeout.

## Reproduce in Wireshark

Open the original pcap (not the CSV) and use `frame.number == N` to inspect a
reported frame. Useful display filters:

```text
ip.addr == 10.10.10.10 && tcp.port == 443
tcp.flags.syn == 1
quic.version == 0x00000001 && quic.long.packet_type == 0
ip.src == 10.10.40.10
udp.port == 443
```

Official references consulted through Context7:
[TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) and
[Wireshark TShark appendix](https://www.wireshark.org/docs/wsug_html_chunked/AppToolstshark.html).
The installed field registry was checked directly. Offline verification
asserted frame counts `[2, 0, 0, 15, 30, 15]`, handshake triples
`[1,2,3]`, `[1,3,5]`, `[1,2,3]`, and empty/coalesced/non-v1 QUIC classification.
