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

