#!/usr/bin/env python3
"""Render a small, local, measured-results page for screenshot evidence."""
import argparse
import csv
import json
from pathlib import Path
from xml.sax.saxutils import escape

import lab


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evaluation", type=Path)
    parser.add_argument("demo", type=Path)
    args = parser.parse_args()
    rows = list(csv.DictReader((args.evaluation / "results.csv").open()))
    validation = json.loads((args.evaluation / "validation.json").read_text())
    demo = json.loads((args.demo / "result.json").read_text())
    if not validation["passed"] or not demo["passed"]:
        raise RuntimeError("Only validated, completed evidence can generate this summary")
    table = []
    for policy in ("baseline", "segmented", "block-quic"):
        for source in ("it-client", "management-client", "guest-client"):
            sample = [r for r in rows if r["policy"] == policy and r["source"] == source]
            good = sum(r["passed"] == "True" for r in sample)
            connected = sum(r["outcome"] == "allowed" for r in sample)
            table.append(f"<tr><td>{policy}</td><td>{source}</td>"
                         f"<td>{good}/{len(sample)}</td><td>{connected}/{len(sample)}</td></tr>")
    html = """<!doctype html><html lang="en"><meta charset="utf-8">
<title>SecureNet measured experiment evidence</title>
<style>body{font:17px system-ui;margin:32px;color:#16324f;max-width:960px}
table{border-collapse:collapse;width:100%}td,th{padding:9px;border:1px solid #b7c8d3;text-align:left}
th{background:#e8f3f4}code{font-size:13px;overflow-wrap:anywhere}p{line-height:1.5}
</style><h1>SecureNet: measured Docker results</h1>
<p>WSU CPTS 455 · Warren Christian · Performance and monitoring</p>
<p>Five authorized trials and three expected-denial trials per combination.
HTTP/1.1, HTTP/2, HTTP/3, TCP/80 control, TCP iperf and UDP iperf.
Policy matches and successful connections are different quantities.</p>
<table><tr><th>Policy</th><th>Client</th><th>Policy matches</th><th>Connections succeeded</th></tr>
""" + "\n".join(table) + "</table>"
    html += f"<p>Live packet demo: {escape(str(demo))}</p>"
    html += "<p>Original failure: client SYNs never reached the router; Docker bridge isolation dropped them. "
    html += "Repaired routed path retains default-DROP and guest denial. Actual HTTP/3 is required; fallback is rejected.</p>"
    html += "<p>These are Docker results, not VirtualBox/OPNsense/VLAN results. "
    html += "VM disks and instructor acceptance of the substitution remain outstanding.</p>"
    html += f"<p>CSV source: <code>{escape(str(args.evaluation))}/results.csv</code><br>"
    html += f"Packet evidence: <code>{escape(str(args.demo))}</code></p></html>"
    target = lab.ARTIFACTS / "experiment-summary.html"
    target.write_text(html)
    print(target)


if __name__ == "__main__":
    main()
