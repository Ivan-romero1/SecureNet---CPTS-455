#!/usr/bin/env python3
"""Offline, frame-referenced packet evidence; never starts captures or lab services."""
import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent
FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.interface_id",
    "sll.ifindex", "sll.pkttype", "ip.src", "ip.dst", "ip.ttl",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
    "tcp.flags.reset", "tcp.seq_raw", "tcp.ack_raw", "tcp.len",
    "tcp.analysis.retransmission", "udp.srcport", "udp.dstport",
    "quic.version", "quic.long.packet_type", "_ws.col.Info",
]
LIMITS = (
    "Counts are captured frames, not unique wire packets. Router any captures can "
    "record ingress and egress copies; duplicate decode/retransmission flags are not "
    "loss estimates. Absence means not observed in this capture window, not proof "
    "of a firewall drop. Correlate policy, counters, capture placement and curl logs. "
    "QUIC v1 Initial visibility does not prove negotiated HTTP/3 or application "
    "success; use curl's negotiated-version evidence. No application decryption, "
    "loss, throughput or latency metrics are computed."
)


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def initial(row):
    # occurrence=a preserves coalesced QUIC packets; align their header fields.
    return any(int(version, 0) == 1 and packet_type == "0"
               for version, packet_type in zip(
                   row["quic.version"].split(","), row["quic.long.packet_type"].split(","))
               if version)


def enabled(value):
    return value.lower() in ("1", "true")


def summarize(rows):
    flows = {}
    for row in rows:
        protocol = "tcp" if row["tcp.srcport"] else "udp" if row["udp.srcport"] else None
        if not protocol:
            continue
        src = (row["ip.src"], row[f"{protocol}.srcport"])
        dst = (row["ip.dst"], row[f"{protocol}.dstport"])
        if not src[0] or not dst[0]:
            continue
        endpoints = tuple(sorted((src, dst)))
        # TCP stream separates reuse of a five-tuple within a capture.
        key = (protocol, endpoints, row["tcp.stream"] if protocol == "tcp" else "")
        flow = flows.setdefault(key, {"protocol": protocol, "endpoints": endpoints,
                                     "tcp_stream": key[2], "directions": {}, "handshake": None})
        direction = f"{src[0]}:{src[1]} -> {dst[0]}:{dst[1]}"
        refs = flow["directions"].setdefault(direction, {
            "frames": [], "syn": [], "synack": [], "ack": [],
            "quic_v1_initial": [], "reset": [], "sll_host": [], "sll_outgoing": [],
        })
        frame = int(row["frame.number"])
        refs["frames"].append(frame)
        if row["sll.pkttype"] == "0":
            refs["sll_host"].append(frame)
        elif row["sll.pkttype"] == "4":
            refs["sll_outgoing"].append(frame)
        if enabled(row["tcp.flags.syn"]):
            refs["synack" if enabled(row["tcp.flags.ack"]) else "syn"].append(frame)
        elif enabled(row["tcp.flags.ack"]):
            refs["ack"].append(frame)
        if enabled(row["tcp.flags.reset"]):
            refs["reset"].append(frame)
        if initial(row):
            refs["quic_v1_initial"].append(frame)
    by_frame = {int(row["frame.number"]): row for row in rows}
    for flow in flows.values():
        directions = list(flow["directions"].values())
        flow["bidirectional"] = len(directions) == 2
        flow["bidirectional_quic_v1_initial"] = (
            len(directions) == 2 and all(d["quic_v1_initial"] for d in directions))
        if flow["protocol"] != "tcp" or len(directions) != 2:
            continue
        for forward, reverse in (directions, directions[::-1]):
            for syn in forward["syn"]:
                for synack in reverse["synack"]:
                    a, b = by_frame[syn], by_frame[synack]
                    if synack <= syn or int(b["tcp.ack_raw"]) != (int(a["tcp.seq_raw"]) + 1) % 2**32:
                        continue
                    for ack in forward["ack"]:
                        c = by_frame[ack]
                        if (ack > synack and int(c["tcp.ack_raw"]) == (int(b["tcp.seq_raw"]) + 1) % 2**32
                                and int(c["tcp.seq_raw"]) == (int(a["tcp.seq_raw"]) + 1) % 2**32):
                            flow["handshake"] = [syn, synack, ack]
                            break
                    if flow["handshake"]:
                        break
                if flow["handshake"]:
                    break
            if flow["handshake"]:
                break
    return list(flows.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo-dir", type=pathlib.Path,
                        help="explicit completed demo directory; recursively reads .pcap/.pcapng")
    parser.add_argument("--tshark", default="/Applications/Wireshark.app/Contents/MacOS/tshark")
    args = parser.parse_args()
    inputs = [("before", ROOT / "artifacts/diagnosis" / f"before-{name}.pcap")
              for name in ("it-client", "router", "web")]
    inputs += [("after", ROOT / "artifacts/diagnosis-20261209T035405Z" / f"{name}.pcap")
               for name in ("it-client", "router", "web")]
    if args.demo_dir:
        demo = args.demo_dir.resolve()
        captures = sorted(p for p in demo.rglob("*") if p.suffix in (".pcap", ".pcapng") and p.is_file())
        if not captures:
            parser.error(f"No .pcap/.pcapng captures in {demo}")
        inputs += [("demo", path) for path in captures]
    for _, path in inputs:
        if not path.is_file():
            parser.error(f"Missing capture: {path}")
    available = {line.split("\t")[2] for line in run([args.tshark, "-G", "fields"]).stdout.splitlines()
                 if line.startswith("F\t")}
    missing = set(FIELDS) - available - {"_ws.col.Info"}
    if missing:
        parser.error(f"Installed tshark lacks fields: {sorted(missing)}")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = ROOT / "artifacts" / f"packet-analysis-{stamp}"
    output.mkdir(parents=True, exist_ok=False)
    report = {"created_utc": stamp, "tshark": run([args.tshark, "--version"]).stdout,
              "limitations": LIMITS, "captures": []}
    markdown = ["# Offline packet analysis", "", LIMITS, ""]
    for index, (group, path) in enumerate(inputs, 1):
        before_hash = digest(path)
        command = [args.tshark, "-n", "-r", str(path), "-T", "fields",
                   "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
                   "-E", "occurrence=a"]
        for field in FIELDS:
            command += ["-e", field]
        decoded = run(command)
        if digest(path) != before_hash:
            raise RuntimeError(f"Capture changed during analysis: {path}; rerun after capture stops")
        csv_name = f"{index:02d}-{group}-{path.stem}.csv"
        (output / csv_name).write_text(decoded.stdout, encoding="utf-8")
        rows = list(csv.DictReader(io.StringIO(decoded.stdout)))
        flows = summarize(rows)
        entry = {"group": group, "source": str(path), "sha256": before_hash,
                 "size_bytes": path.stat().st_size, "csv": csv_name, "command": command,
                 "decoder_stderr": decoded.stderr, "captured_frames": len(rows), "flows": flows}
        report["captures"].append(entry)
        markdown += [f"## {group}: `{path.name}`", "", f"Source: `{path}`",
                     f"SHA-256: `{before_hash}`",
                     f"Captured frames: {len(rows)}. Packet fields: `{csv_name}`.", ""]
        for flow in flows:
            markdown += [f"- {flow['protocol'].upper()} {flow['endpoints']}; "
                         f"bidirectional={flow['bidirectional']}; "
                         f"SYN/SYNACK/ACK frames={flow['handshake']}; "
                         f"bidirectional QUIC v1 Initial={flow['bidirectional_quic_v1_initial']}"]
            for direction, refs in flow["directions"].items():
                markdown.append(f"  - `{direction}`: " + "; ".join(
                    f"{name}={frames}" for name, frames in refs.items() if frames))
            if not flow["bidirectional"]:
                markdown.append("  - No reverse transport packets observed in this capture window.")
        markdown.append("")
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (output / "summary.md").write_text("\n".join(markdown) + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
