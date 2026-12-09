# Offline packet analysis

Counts are captured frames, not unique wire packets. Router any captures can record ingress and egress copies; duplicate decode/retransmission flags are not loss estimates. Absence means not observed in this capture window, not proof of a firewall drop. Correlate policy, counters, capture placement and curl logs. QUIC v1 Initial visibility does not prove negotiated HTTP/3 or application success; use curl's negotiated-version evidence. No application decryption, loss, throughput or latency metrics are computed.

## before: `before-it-client.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/diagnosis/before-it-client.pcap`
SHA-256: `c5957895c4cffd897f74825b204901d2d6892bae35005c45b96b2fff81c6da73`
Captured frames: 2. Packet fields: `01-before-before-it-client.csv`.

- TCP (('10.10.10.10', '39710'), ('10.10.20.10', '443')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:39710 -> 10.10.20.10:443`: frames=[1, 2]; syn=[1, 2]; sll_outgoing=[1, 2]
  - No reverse transport packets observed in this capture window.

## before: `before-router.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/diagnosis/before-router.pcap`
SHA-256: `e3f42e2687636327d7f18c9635173252505b4a838fa6829a755bab06c9c69749`
Captured frames: 0. Packet fields: `02-before-before-router.csv`.


## before: `before-web.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/diagnosis/before-web.pcap`
SHA-256: `e3f42e2687636327d7f18c9635173252505b4a838fa6829a755bab06c9c69749`
Captured frames: 0. Packet fields: `03-before-before-web.csv`.


## after: `it-client.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/diagnosis-20261209T035405Z/it-client.pcap`
SHA-256: `239b5e45199ef5b1a539aaff6d166ec6c4e36a9690fd405484e4ddb6e6879543`
Captured frames: 15. Packet fields: `04-after-it-client.csv`.

- TCP (('10.10.10.10', '43470'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=[1, 2, 3]; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:43470 -> 10.10.20.10:443`: frames=[1, 3, 4, 7, 8, 9, 12, 13, 15]; syn=[1]; ack=[3, 4, 7, 8, 9, 12, 13]; reset=[15]; sll_outgoing=[1, 3, 4, 7, 8, 9, 12, 13, 15]
  - `10.10.20.10:443 -> 10.10.10.10:43470`: frames=[2, 5, 6, 10, 11, 14]; synack=[2]; ack=[5, 6, 10, 11, 14]; sll_host=[2, 5, 6, 10, 11, 14]

## after: `router.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/diagnosis-20261209T035405Z/router.pcap`
SHA-256: `1cc253a2803ce63268d21cd28a37eb5753b9fdf5ac4c92ed355cef3bf4826a44`
Captured frames: 30. Packet fields: `05-after-router.csv`.

- TCP (('10.10.10.10', '43470'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=[1, 3, 5]; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:43470 -> 10.10.20.10:443`: frames=[1, 2, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 23, 24, 25, 26, 29, 30]; syn=[1, 2]; ack=[5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 23, 24, 25, 26]; reset=[29, 30]; sll_host=[1, 5, 7, 13, 15, 17, 23, 25, 29]; sll_outgoing=[2, 6, 8, 14, 16, 18, 24, 26, 30]
  - `10.10.20.10:443 -> 10.10.10.10:43470`: frames=[3, 4, 9, 10, 11, 12, 19, 20, 21, 22, 27, 28]; synack=[3, 4]; ack=[9, 10, 11, 12, 19, 20, 21, 22, 27, 28]; sll_host=[3, 9, 11, 19, 21, 27]; sll_outgoing=[4, 10, 12, 20, 22, 28]

## after: `web.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/diagnosis-20261209T035405Z/web.pcap`
SHA-256: `1356671b1da1db4180ba3df1262771dec816643dbf8c682313b4474eb95e14b7`
Captured frames: 15. Packet fields: `06-after-web.csv`.

- TCP (('10.10.10.10', '43470'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=[1, 2, 3]; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:43470 -> 10.10.20.10:443`: frames=[1, 3, 4, 7, 8, 9, 12, 13, 15]; syn=[1]; ack=[3, 4, 7, 8, 9, 12, 13]; reset=[15]; sll_host=[1, 3, 4, 7, 8, 9, 12, 13, 15]
  - `10.10.20.10:443 -> 10.10.10.10:43470`: frames=[2, 5, 6, 10, 11, 14]; synack=[2]; ack=[5, 6, 10, 11, 14]; sll_outgoing=[2, 5, 6, 10, 11, 14]

## demo: `baseline.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/demo-20261209T040540367414Z/baseline.pcap`
SHA-256: `a37761c451b17a62d4bd5b2564e6a616d9dca13e13cd0c73ed80f591c4324289`
Captured frames: 123. Packet fields: `07-demo-baseline.csv`.

- TCP (('10.10.10.10', '42883'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=[1, 3, 5]; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:42883 -> 10.10.20.10:443`: frames=[1, 2, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 21, 22, 25, 26, 29, 30]; syn=[1, 2]; ack=[5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 21, 22, 25, 26, 29, 30]; reset=[29, 30]; sll_host=[1, 5, 7, 13, 15, 17, 21, 25, 29]; sll_outgoing=[2, 6, 8, 14, 16, 18, 22, 26, 30]
  - `10.10.20.10:443 -> 10.10.10.10:42883`: frames=[3, 4, 9, 10, 11, 12, 19, 20, 23, 24, 27, 28]; synack=[3, 4]; ack=[9, 10, 11, 12, 19, 20, 23, 24, 27, 28]; sll_host=[3, 9, 11, 19, 23, 27]; sll_outgoing=[4, 10, 12, 20, 24, 28]
- UDP (('10.10.10.10', '42884'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=True
  - `10.10.10.10:42884 -> 10.10.20.10:443`: frames=[31, 32, 39, 40, 41, 42, 43, 44, 47, 48, 49, 50, 53, 54, 57, 58]; quic_v1_initial=[31, 32, 39, 40]; sll_host=[31, 39, 41, 43, 47, 49, 53, 57]; sll_outgoing=[32, 40, 42, 44, 48, 50, 54, 58]
  - `10.10.20.10:443 -> 10.10.10.10:42884`: frames=[33, 34, 35, 36, 37, 38, 45, 46, 51, 52, 55, 56]; quic_v1_initial=[33, 34]; sll_host=[33, 35, 37, 45, 51, 55]; sll_outgoing=[34, 36, 38, 46, 52, 56]
- TCP (('10.10.20.10', '443'), ('10.10.30.10', '42885')); bidirectional=True; SYN/SYNACK/ACK frames=[59, 61, 63]; bidirectional QUIC v1 Initial=False
  - `10.10.30.10:42885 -> 10.10.20.10:443`: frames=[59, 60, 63, 64, 65, 66, 71, 72, 73, 74, 75, 76, 79, 80, 83, 84, 85, 86, 89, 90]; syn=[59, 60]; ack=[63, 64, 65, 66, 71, 72, 73, 74, 75, 76, 79, 80, 83, 84, 85, 86]; reset=[89, 90]; sll_host=[59, 63, 65, 71, 73, 75, 79, 83, 85, 89]; sll_outgoing=[60, 64, 66, 72, 74, 76, 80, 84, 86, 90]
  - `10.10.20.10:443 -> 10.10.30.10:42885`: frames=[61, 62, 67, 68, 69, 70, 77, 78, 81, 82, 87, 88]; synack=[61, 62]; ack=[67, 68, 69, 70, 77, 78, 81, 82, 87, 88]; sll_host=[61, 67, 69, 77, 81, 87]; sll_outgoing=[62, 68, 70, 78, 82, 88]
- UDP (('10.10.20.10', '443'), ('10.10.30.10', '42886')); bidirectional=True; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=True
  - `10.10.30.10:42886 -> 10.10.20.10:443`: frames=[91, 92, 99, 100, 101, 102, 103, 104, 107, 108, 109, 110, 113, 114, 117, 118]; quic_v1_initial=[91, 92, 99, 100]; sll_host=[91, 99, 101, 103, 107, 109, 113, 117]; sll_outgoing=[92, 100, 102, 104, 108, 110, 114, 118]
  - `10.10.20.10:443 -> 10.10.30.10:42886`: frames=[93, 94, 95, 96, 97, 98, 105, 106, 111, 112, 115, 116]; quic_v1_initial=[93, 94]; sll_host=[93, 95, 97, 105, 111, 115]; sll_outgoing=[94, 96, 98, 106, 112, 116]
- TCP (('10.10.20.10', '443'), ('10.10.40.10', '42887')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.40.10:42887 -> 10.10.20.10:443`: frames=[119, 120, 121]; syn=[119, 120, 121]; sll_host=[119, 120, 121]
  - No reverse transport packets observed in this capture window.
- UDP (('10.10.20.10', '443'), ('10.10.40.10', '42888')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.40.10:42888 -> 10.10.20.10:443`: frames=[122, 123]; quic_v1_initial=[122, 123]; sll_host=[122, 123]
  - No reverse transport packets observed in this capture window.

## demo: `block-quic.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/demo-20261209T040540367414Z/block-quic.pcap`
SHA-256: `721ff2246b7a6b7cdb4dfbd70350c616bc9b2d53536ccb8bceac557e3122de8d`
Captured frames: 73. Packet fields: `08-demo-block-quic.csv`.

- TCP (('10.10.10.10', '42895'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=[1, 3, 5]; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:42895 -> 10.10.20.10:443`: frames=[1, 2, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 21, 22, 25, 26, 27, 28, 31, 32]; syn=[1, 2]; ack=[5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 21, 22, 25, 26, 27, 28]; reset=[31, 32]; sll_host=[1, 5, 7, 13, 15, 17, 21, 25, 27, 31]; sll_outgoing=[2, 6, 8, 14, 16, 18, 22, 26, 28, 32]
  - `10.10.20.10:443 -> 10.10.10.10:42895`: frames=[3, 4, 9, 10, 11, 12, 19, 20, 23, 24, 29, 30]; synack=[3, 4]; ack=[9, 10, 11, 12, 19, 20, 23, 24, 29, 30]; sll_host=[3, 9, 11, 19, 23, 29]; sll_outgoing=[4, 10, 12, 20, 24, 30]
- UDP (('10.10.10.10', '42896'), ('10.10.20.10', '443')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:42896 -> 10.10.20.10:443`: frames=[33, 34]; quic_v1_initial=[33, 34]; sll_host=[33, 34]
  - No reverse transport packets observed in this capture window.
- TCP (('10.10.20.10', '443'), ('10.10.30.10', '42897')); bidirectional=True; SYN/SYNACK/ACK frames=[35, 37, 39]; bidirectional QUIC v1 Initial=False
  - `10.10.30.10:42897 -> 10.10.20.10:443`: frames=[35, 36, 39, 40, 41, 42, 47, 48, 49, 50, 51, 52, 55, 56, 59, 60, 61, 62, 65, 66]; syn=[35, 36]; ack=[39, 40, 41, 42, 47, 48, 49, 50, 51, 52, 55, 56, 59, 60, 61, 62]; reset=[65, 66]; sll_host=[35, 39, 41, 47, 49, 51, 55, 59, 61, 65]; sll_outgoing=[36, 40, 42, 48, 50, 52, 56, 60, 62, 66]
  - `10.10.20.10:443 -> 10.10.30.10:42897`: frames=[37, 38, 43, 44, 45, 46, 53, 54, 57, 58, 63, 64]; synack=[37, 38]; ack=[43, 44, 45, 46, 53, 54, 57, 58, 63, 64]; sll_host=[37, 43, 45, 53, 57, 63]; sll_outgoing=[38, 44, 46, 54, 58, 64]
- UDP (('10.10.20.10', '443'), ('10.10.30.10', '42898')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.30.10:42898 -> 10.10.20.10:443`: frames=[67, 68]; quic_v1_initial=[67, 68]; sll_host=[67, 68]
  - No reverse transport packets observed in this capture window.
- TCP (('10.10.20.10', '443'), ('10.10.40.10', '42899')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.40.10:42899 -> 10.10.20.10:443`: frames=[69, 70, 71]; syn=[69, 70, 71]; sll_host=[69, 70, 71]
  - No reverse transport packets observed in this capture window.
- UDP (('10.10.20.10', '443'), ('10.10.40.10', '42900')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.40.10:42900 -> 10.10.20.10:443`: frames=[72, 73]; quic_v1_initial=[72, 73]; sll_host=[72, 73]
  - No reverse transport packets observed in this capture window.

## demo: `segmented.pcap`

Source: `/Users/warrenchristian/Developer/securenet-2026-12-08/project/artifacts/demo-20261209T040540367414Z/segmented.pcap`
SHA-256: `e129af4cf17d4ebe5f990d3551b1385226f4f23fc166a6ca73f072cb47651b27`
Captured frames: 133. Packet fields: `09-demo-segmented.csv`.

- TCP (('10.10.10.10', '42889'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=[1, 3, 5]; bidirectional QUIC v1 Initial=False
  - `10.10.10.10:42889 -> 10.10.20.10:443`: frames=[1, 2, 5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 21, 22, 25, 26, 29, 30, 33, 34, 35, 36]; syn=[1, 2]; ack=[5, 6, 7, 8, 13, 14, 15, 16, 17, 18, 21, 22, 25, 26, 29, 30]; reset=[33, 34, 35, 36]; sll_host=[1, 5, 7, 13, 15, 17, 21, 25, 29, 33, 35]; sll_outgoing=[2, 6, 8, 14, 16, 18, 22, 26, 30, 34, 36]
  - `10.10.20.10:443 -> 10.10.10.10:42889`: frames=[3, 4, 9, 10, 11, 12, 19, 20, 23, 24, 27, 28, 31, 32]; synack=[3, 4]; ack=[9, 10, 11, 12, 19, 20, 23, 24, 27, 28, 31, 32]; sll_host=[3, 9, 11, 19, 23, 27, 31]; sll_outgoing=[4, 10, 12, 20, 24, 28, 32]
- UDP (('10.10.10.10', '42890'), ('10.10.20.10', '443')); bidirectional=True; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=True
  - `10.10.10.10:42890 -> 10.10.20.10:443`: frames=[37, 38, 45, 46, 47, 48, 49, 50, 53, 54, 55, 56, 59, 60, 63, 64]; quic_v1_initial=[37, 38, 45, 46]; sll_host=[37, 45, 47, 49, 53, 55, 59, 63]; sll_outgoing=[38, 46, 48, 50, 54, 56, 60, 64]
  - `10.10.20.10:443 -> 10.10.10.10:42890`: frames=[39, 40, 41, 42, 43, 44, 51, 52, 57, 58, 61, 62]; quic_v1_initial=[39, 40]; sll_host=[39, 41, 43, 51, 57, 61]; sll_outgoing=[40, 42, 44, 52, 58, 62]
- TCP (('10.10.20.10', '443'), ('10.10.30.10', '42891')); bidirectional=True; SYN/SYNACK/ACK frames=[65, 67, 69]; bidirectional QUIC v1 Initial=False
  - `10.10.30.10:42891 -> 10.10.20.10:443`: frames=[65, 66, 69, 70, 71, 72, 77, 78, 79, 80, 81, 82, 85, 86, 89, 90, 93, 94, 97, 98, 99, 100]; syn=[65, 66]; ack=[69, 70, 71, 72, 77, 78, 79, 80, 81, 82, 85, 86, 89, 90, 93, 94]; reset=[97, 98, 99, 100]; sll_host=[65, 69, 71, 77, 79, 81, 85, 89, 93, 97, 99]; sll_outgoing=[66, 70, 72, 78, 80, 82, 86, 90, 94, 98, 100]
  - `10.10.20.10:443 -> 10.10.30.10:42891`: frames=[67, 68, 73, 74, 75, 76, 83, 84, 87, 88, 91, 92, 95, 96]; synack=[67, 68]; ack=[73, 74, 75, 76, 83, 84, 87, 88, 91, 92, 95, 96]; sll_host=[67, 73, 75, 83, 87, 91, 95]; sll_outgoing=[68, 74, 76, 84, 88, 92, 96]
- UDP (('10.10.20.10', '443'), ('10.10.30.10', '42892')); bidirectional=True; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=True
  - `10.10.30.10:42892 -> 10.10.20.10:443`: frames=[101, 102, 109, 110, 111, 112, 113, 114, 117, 118, 119, 120, 123, 124, 127, 128]; quic_v1_initial=[101, 102, 109, 110]; sll_host=[101, 109, 111, 113, 117, 119, 123, 127]; sll_outgoing=[102, 110, 112, 114, 118, 120, 124, 128]
  - `10.10.20.10:443 -> 10.10.30.10:42892`: frames=[103, 104, 105, 106, 107, 108, 115, 116, 121, 122, 125, 126]; quic_v1_initial=[103, 104]; sll_host=[103, 105, 107, 115, 121, 125]; sll_outgoing=[104, 106, 108, 116, 122, 126]
- TCP (('10.10.20.10', '443'), ('10.10.40.10', '42893')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.40.10:42893 -> 10.10.20.10:443`: frames=[129, 130, 131]; syn=[129, 130, 131]; sll_host=[129, 130, 131]
  - No reverse transport packets observed in this capture window.
- UDP (('10.10.20.10', '443'), ('10.10.40.10', '42894')); bidirectional=False; SYN/SYNACK/ACK frames=None; bidirectional QUIC v1 Initial=False
  - `10.10.40.10:42894 -> 10.10.20.10:443`: frames=[132, 133]; quic_v1_initial=[132, 133]; sll_host=[132, 133]
  - No reverse transport packets observed in this capture window.

