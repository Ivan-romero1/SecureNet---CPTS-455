# Slide benchmarks

## IT client medians

| IT client median | Baseline | Segmented | Block-QUIC |
|---|---:|---:|---:|
| HTTP/1.1 TTFB (ms) | 2.152 | 2.012 | 1.755 |
| HTTP/2 TTFB (ms) | 2.062 | 2.146 | 2.130 |
| HTTP/3 TTFB (ms) | 2.582 | 2.352 | DENIED |
| HTTP/1.1 application throughput (Mbit/s) | 4245.784 | 4467.967 | 4931.212 |
| HTTP/2 application throughput (Mbit/s) | 4117.108 | 4289.203 | 4175.774 |
| HTTP/3 application throughput (Mbit/s) | 3482.557 | 3148.581 | DENIED |
| TCP iperf receiver (Gbit/s) | 78.481 | 79.395 | 78.657 |
| UDP iperf jitter (ms) | 0.043 | 0.034 | 0.036 |

Five successful trials per allowed cell; three attempts per denied cell.
DENIED means no connection and no performance value, never zero throughput.
CSV retains unrounded decimal summaries (median, n, min, max) for **IT and
management separately**, including all observed successful timing, byte,
throughput, retransmit, jitter and loss metrics. Denied cells are omitted.
HTTP/80 successes are 308 redirect controls, not 8 MiB HTTPS transfers.

## Copy-ready findings

- **222/222 trials matched policy:** 150 authorized successes and 72 expected
  denials (54 guest, 6 authorized HTTP/3, 12 authorized TCP/80 controls).
- **20/20 permitted HTTP/3 transfers negotiated HTTP/3** and returned all
  8,388,608 bytes. Block-QUIC denied 6 authorized HTTP/3 attempts while
  **20/20 authorized TCP HTTPS transfers succeeded** (10 HTTP/1.1, 10 HTTP/2).
- **UDP loss: 0 / 129,554 receiver-reported datagrams across 30 trials**,
  both authorized clients. Offered load: 10 Mbit/s, 5 seconds, one stream,
  1,448-byte payloads. Guest control-channel denials are not UDP loss samples.

## Measurement and interpretation

HTTP uses an 8 MiB payload and a fresh process/connection per trial. TTFB is
curl time_starttransfer × 1,000 and includes connection/TLS, not path RTT.
Application throughput is payload bytes / time_total × 8 / 1,000,000.
TCP iperf receiver throughput is receiver bit/s / 1,000,000,000; UDP jitter
is the receiver-reported milliseconds. TCP and HTTP are separate workloads,
never pooled. All summaries select passed, expected-allow, allowed outcomes.

Short, serial, shared-host samples are descriptive: fixed policy order,
no randomized crossover or dedicated warm-up, uncontrolled host workloads.
No statistical or causal firewall-overhead claim, general HTTP/3 superiority
claim, WAN/physical-wire-speed claim, or VM experiment claim is supported.
The approximately 78–79 Gbit/s TCP result describes an in-memory virtual path.
Zero observed UDP loss applies only to the tested light load, not saturation.
Platform: Apple M4 host, native ARM64 clients, Docker Desktop.
Method reference: `docs/RUNTIME-RESULTS.md` and `evaluation.py`.

## Files and reproduction

Each chart has a white-background PNG and vector SVG:
`it-http-ttfb`, `it-http-throughput`, `it-tcp-iperf`, `it-udp-jitter`.
Chart values are rounded for slides; use `benchmark-medians.csv` for precision.

From the project directory:
```sh
.venv-deliverables/bin/python build_slide_data.py
```

Input: `artifacts/evaluation-20261209T035554.918356Z-cda4f85d/results.csv`

Input SHA-256: `f6dff51a764e5d8eb0a311e097837a5cfd1525905662e43ceced0c80cdbff7dd`

All outputs are generated offline; no new network experiments.
