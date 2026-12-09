"""Build slide-ready descriptive summaries from the fixed, offline evaluation CSV."""
import csv
import hashlib
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from statistics import median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parent
INPUT = ROOT / "artifacts/evaluation-20261209T035554.918356Z-cda4f85d/results.csv"
OUT = ROOT / "deliverables/slide-data"
POLICIES = ("baseline", "segmented", "block-quic")
LABELS = ("Baseline", "Segmented", "Block-QUIC")
CLIENTS = ("it-client", "management-client")
# Include all observed successful timing, transfer, and loss metrics, not metadata.
METRICS = {
    "wall_time_s": ("wall_time_s", "s", "1"),
    "size_download_bytes": ("size_download_bytes", "bytes", "1"),
    "ttfb_s": ("fresh_connection_ttfb_ms", "ms", "1000"),
    "total_s": ("http_total_ms", "ms", "1000"),
    "application_throughput_Bps": ("http_application_throughput_Mbit_s", "Mbit/s", "0.000008"),
    "tcp_sender_bps": ("tcp_sender_Gbit_s", "Gbit/s", "0.000000001"),
    "tcp_receiver_bps": ("tcp_receiver_Gbit_s", "Gbit/s", "0.000000001"),
    "tcp_retransmits": ("tcp_retransmits", "count", "1"),
    "udp_receiver_bps": ("udp_receiver_Mbit_s", "Mbit/s", "0.000001"),
    "udp_jitter_ms": ("udp_jitter_ms", "ms", "1"),
    "udp_lost_packets": ("udp_lost_packets", "datagrams", "1"),
    "udp_packets": ("udp_packets", "datagrams", "1"),
    "udp_loss_percent": ("udp_loss_percent", "%", "1"),
}


def build():
    rows = list(csv.DictReader(INPUT.read_text().splitlines()))
    assert len(rows) == 222 and all(r["passed"] == "True" for r in rows)
    success = [r for r in rows if r["expected"] == "allow" and r["outcome"] == "allowed"]
    denied = [r for r in rows if r["expected"] == "deny" and r["outcome"] == "network_nonresponse"]
    assert len(success) == 150 and len(denied) == 72
    cells = defaultdict(list)
    for r in rows:
        cells[r["source"], r["policy"], r["protocol"]].append(r)
    assert all(len(rs) == (5 if rs[0]["expected"] == "allow" else 3) for rs in cells.values())
    h3 = [r for r in success if r["protocol"] == "http3"]
    assert len(h3) == 20
    assert all(r["http_version"] == "3" and r["size_download_bytes"] == "8388608" for r in h3)
    assert len([r for r in denied if r["source"] in CLIENTS and r["protocol"] == "http3"]) == 6
    assert len([r for r in success if r["policy"] == "block-quic" and r["protocol"] in ("http1.1", "http2")]) == 20
    udp = [r for r in success if r["protocol"] == "iperf_udp"]
    lost = sum(int(r["udp_lost_packets"]) for r in udp)
    packets = sum(int(r["udp_packets"]) for r in udp)
    assert (len(udp), lost, packets) == (30, 0, 129554)
    OUT.mkdir(parents=True, exist_ok=True)
    records, values = [], {}
    for client in CLIENTS:
        for policy in POLICIES:
            for protocol in ("http1.1", "http2", "http3", "http80", "iperf_tcp", "iperf_udp"):
                rs = [r for r in cells[client, policy, protocol] if r in success]
                for field, (metric, unit, scale) in METRICS.items():
                    nums = [Decimal(r[field]) * Decimal(scale) for r in rs if r[field]]
                    if not nums:
                        continue
                    value = median(nums)
                    values[client, policy, protocol, field] = value
                    records.append(dict(client=client, policy=policy, protocol=protocol,
                                        metric=metric, unit=unit, n=len(nums),
                                        median=value, min=min(nums), max=max(nums)))
    with (OUT / "benchmark-medians.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("client", "policy", "protocol", "metric", "unit", "n", "median", "min", "max"))
        writer.writeheader()
        writer.writerows(records)

    plt.rcParams.update({"font.size": 18, "axes.labelsize": 19, "xtick.labelsize": 20,
                         "ytick.labelsize": 17, "svg.hashsalt": "slide-data",
                         "figure.facecolor": "white", "axes.facecolor": "white"})
    colors = ("#176B9A", "#D07918", "#6856A8")

    def chart(name, title, subtitle, field, protocols, legend, unit, digits, note):
        fig, ax = plt.subplots(figsize=(14, 8))
        fig.subplots_adjust(left=.11, right=.97, bottom=.22, top=.70)
        fig.text(.065, .93, title, fontsize=29, weight="bold")
        fig.text(.065, .865, subtitle, fontsize=19, color="#444444")
        width = .23 if len(protocols) == 3 else .46
        maximum = max(float(values["it-client", p, proto, field])
                      for p in POLICIES for proto in protocols
                      if ("it-client", p, proto, field) in values)
        for j, (proto, label) in enumerate(zip(protocols, legend)):
            for i, policy in enumerate(POLICIES):
                x = i + (j - (len(protocols) - 1) / 2) * width
                value = values.get(("it-client", policy, proto, field))
                if value is None:
                    ax.text(x, maximum * .08, "DENIED", ha="center", va="bottom",
                            rotation=90, fontsize=17, weight="bold", color=colors[j])
                    continue
                ax.bar(x, float(value), width * .91, color=colors[j], label=label if i == 0 else None)
                ax.text(x, float(value) + maximum * .025, f"{value:.{digits}f}",
                        ha="center", va="bottom", fontsize=17)
        ax.set_xticks(range(3), LABELS)
        ax.set_ylabel(unit, labelpad=12)
        ax.set_ylim(0, maximum * 1.23)
        ax.set_xlim(-.55, 2.55)
        ax.set_axisbelow(True)
        ax.yaxis.grid(True, color="#DDE2E6")
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        if len(protocols) > 1:
            ax.legend(loc="lower left", bbox_to_anchor=(0, 1.015), ncol=3,
                      frameon=False, fontsize=19, borderaxespad=0)
        fig.text(.065, .105, note, fontsize=17, color="#444444")
        fig.text(.065, .055, "Apple M4 • native ARM64 • Docker Desktop • shared host • serial trials",
                 fontsize=16, color="#555555")
        for ext in ("png", "svg"):
            fig.savefig(OUT / f"{name}.{ext}", dpi=180, facecolor="white",
                        metadata={"Date": None} if ext == "svg" else None)
        plt.close(fig)

    chart("it-http-ttfb", "IT client | Fresh-connection TTFB",
          "8 MiB HTTPS transfers • median of 5 successful trials per cell",
          "ttfb_s", ("http1.1", "http2", "http3"), ("HTTP/1.1", "HTTP/2", "HTTP/3"),
          "TTFB (ms)", 3, "TTFB includes connection/TLS; not path RTT. DENIED = 3 attempts, no connection.")
    chart("it-http-throughput", "IT client | HTTP application throughput",
          "8 MiB HTTPS transfers • fresh connection • median of 5 successes per cell",
          "application_throughput_Bps", ("http1.1", "http2", "http3"), ("HTTP/1.1", "HTTP/2", "HTTP/3"),
          "Application throughput (Mbit/s)", 1, "Payload bits / total HTTP time. DENIED is not zero throughput. Descriptive comparison.")
    chart("it-tcp-iperf", "IT client | TCP iperf receiver throughput",
          "5-second trials • one stream • median of 5 successful trials per cell",
          "tcp_receiver_bps", ("iperf_tcp",), ("TCP",), "Receiver throughput (Gbit/s)", 3,
          "Separate transport benchmark; not pooled with HTTP. Virtual path, not physical wire speed.")
    chart("it-udp-jitter", "IT client | UDP receiver jitter",
          "10 Mbit/s offered • 5 seconds • one stream • median of 5 successes per cell",
          "udp_jitter_ms", ("iperf_udp",), ("UDP",), "Receiver jitter (ms)", 3,
          "Both authorized clients: 0 / 129,554 datagrams lost across 30 trials (tested light load).")

    table_rows = [
        ("HTTP/1.1 TTFB (ms)", "http1.1", "ttfb_s"),
        ("HTTP/2 TTFB (ms)", "http2", "ttfb_s"),
        ("HTTP/3 TTFB (ms)", "http3", "ttfb_s"),
        ("HTTP/1.1 application throughput (Mbit/s)", "http1.1", "application_throughput_Bps"),
        ("HTTP/2 application throughput (Mbit/s)", "http2", "application_throughput_Bps"),
        ("HTTP/3 application throughput (Mbit/s)", "http3", "application_throughput_Bps"),
        ("TCP iperf receiver (Gbit/s)", "iperf_tcp", "tcp_receiver_bps"),
        ("UDP iperf jitter (ms)", "iperf_udp", "udp_jitter_ms"),
    ]
    table = ["| IT client median | Baseline | Segmented | Block-QUIC |",
             "|---|---:|---:|---:|"]
    for label, proto, field in table_rows:
        formatted = []
        for policy in POLICIES:
            v = values.get(("it-client", policy, proto, field))
            formatted.append("DENIED" if v is None else f"{v:.3f}")
        table.append("| " + " | ".join([label] + formatted) + " |")
    digest = hashlib.sha256(INPUT.read_bytes()).hexdigest()
    text = f"""# Slide benchmarks

## IT client medians

{chr(10).join(table)}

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

Input: `{INPUT.relative_to(ROOT)}`

Input SHA-256: `{digest}`

All outputs are generated offline; no new network experiments.
"""
    (OUT / "benchmarks.md").write_text(text)
    print("\n".join(table))
    print(f"\nInput SHA-256: {digest}\nWrote {len(records)} metric summaries to {OUT}")


if __name__ == "__main__":
    build()
