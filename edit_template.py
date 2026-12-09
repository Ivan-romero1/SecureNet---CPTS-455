#!/usr/bin/env python3
"""Edit the backed-up team PPTX in place structurally; never touch Downloads.

Run: .venv-deliverables/bin/python edit_template.py
All numeric performance cells are read from the measured deliverable CSVs.
Native PowerPoint/Keynote rendering remains a separate release check.
"""
from copy import deepcopy
import csv
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile, ZIP_DEFLATED
from xml.etree import ElementTree as ET

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.slide import Slide
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "artifacts/existing-slides"
SOURCE = EVIDENCE / "455 Template.original.pptx"
OUTPUT = ROOT / "deliverables/455 Template.pptx"
DATA = "artifacts/evaluation-20261209T035554.918356Z-cda4f85d"
DEMO = "artifacts/demo-20261209T040540367414Z"
PACKETS = "artifacts/packet-analysis-20261209T040734.855634Z/summary.md"
EXPECTED_HASH = "7058bff35767a49b17f063885cc106f0c0e145fc7d910b1f2a4d64eedd0e09db"
INK, MUTED, BLUE, LIME, WHITE = "09090B", "52525B", "4F46E5", "A3E635", "FAFAFA"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replace(shape, text, size=None):
    """Keep the original paragraph/run styling for short template labels."""
    tf = shape.text_frame
    p = tf.paragraphs[0]
    r = p.runs[0] if p.runs else p.add_run()
    r.text = text
    for other in p.runs[1:]:
        other.text = ""
    for other in tf.paragraphs[1:]:
        other._p.getparent().remove(other._p)
    if size:
        r.font.size = Pt(size)


def box(slide, text, x, y, w, h, size=22, color=INK, bold=False,
        font="Arial", fill=None):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = shape.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(.04)
    tf.margin_top = tf.margin_bottom = Inches(.02)
    for i, line in enumerate(text.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(10)
        r = p.add_run()
        r.text = line
        r.font.name = font
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.color.rgb = RGBColor.from_string(color)
    if fill:
        shape.fill.solid()
        shape.fill.fore_color.rgb = RGBColor.from_string(fill)
    return shape


def notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text


def footer(slide, text, dark=False):
    box(slide, text, .55, 6.96, 12.15, .3, 10,
        "A1A1AA" if dark else MUTED)


def normalize_bullets(shape):
    """Avoid QuickLook's incorrect negative hanging-indent interpretation."""
    shape.left = Inches(.55)
    shape.width = Inches(12.15)
    shape.text_frame.margin_left = Inches(.04)
    for p in shape.text_frame.paragraphs:
        ppr = p._p.get_or_add_pPr()
        ppr.set("indent", "0")
        ppr.set("marL", "0")
        for child in list(ppr):
            if child.tag.rsplit("}", 1)[-1].startswith("bu"):
                ppr.remove(child)
        # Use the same XML implementation as existing paragraph properties.
        ppr.append(ppr.makeelement(
            "{http://schemas.openxmlformats.org/drawingml/2006/main}buNone"))
        p.runs[0].text = "• " + p.runs[0].text


def white_slide(prs, source, title, section):
    """Reuse the original white architecture slide's actual layout and shapes."""
    s = prs.slides.add_slide(source.slide_layout)
    for sh in list(s.shapes):
        sh._element.getparent().remove(sh._element)
    for sh in source.shapes:
        s.shapes._spTree.insert_element_before(deepcopy(sh._element), "p:extLst")
    bg = source._element.cSld.find("{http://schemas.openxmlformats.org/presentationml/2006/main}bg")
    if bg is not None:
        s._element.cSld.insert(0, deepcopy(bg))
    replace(s.shapes[0], section)
    replace(s.shapes[1], title)
    # The original scaffold body is unused; keep only its header/title.
    for sh in list(s.shapes)[2:]:
        sh._element.getparent().remove(sh._element)
    return s


def grid(slide, headers, rows, widths, y=2.05, row_h=.65, size=18, dark=False):
    x = .58
    for head, width in zip(headers, widths):
        box(slide, head, x, y, width-.06, .5, size-1,
            LIME if dark else BLUE, True)
        x += width
    for n, row in enumerate(rows):
        x = .58
        for value, width in zip(row, widths):
            box(slide, str(value), x, y+.63+n*row_h, width-.06, row_h-.08,
                size, WHITE if dark else INK)
            x += width


def metric(number, protocol, scale=1):
    with (ROOT / f"deliverables/metric-{number:02}.csv").open() as f:
        rows = list(csv.DictReader(f))
    result = []
    for policy in ["baseline", "segmented", "block-quic"]:
        row = next((r for r in rows if r["source"] == "it-client"
                    and r["policy"] == policy and r["protocol"] == protocol), None)
        result.append(f"{float(row['median'])*scale:,.3f}" if row else "Denied")
    return result


def main():
    assert digest(SOURCE) == EXPECTED_HASH, "Original template backup changed"
    prs = Presentation(SOURCE)
    original = list(prs.slides)
    title, problem, methods, risks, objectives, architecture, policy, closing = original
    scaffold = deepcopy(architecture._element)
    summary = json.loads((ROOT / "deliverables/summary.json").read_text())
    raw = json.loads((ROOT / DATA / "results.json").read_text())
    assert raw["passed"] and raw["completed_trials"] == len(raw["results"]) == 222
    assert sum(r["attempted"] for r in summary) == 222
    assert sum(r["success"] for r in summary) == 150
    assert sum(r["failure"] for r in summary) == 72

    replace(title.shapes[4], "SECURE NET // 2026")
    replace(title.shapes[5], "TCP / QUIC LAB")
    # Preserve team attribution verbatim; enlarge its box to avoid a single-line crop.
    title.shapes[7].width = Inches(8)
    title.shapes[7].height = Inches(.6)
    box(title, "Network segmentation, firewall automation\nand measured protocol behavior",
        .83, 3.45, 7.6, .65, 19, "E4E4E7")
    notes(title, "Team attribution retained from the original template. "
          "Proposal roles: Logan Pooran—network infrastructure; Ivan Romero—security and protocols; "
          "Warren Christian—performance and monitoring, packet analysis, troubleshooting and evaluation. "
          "Source: docs/project-proposal.pdf, pp. 1–2. All reported measurements are the Docker adaptation.")

    box(problem, "Separate roles. Verify boundaries.", .58, 1.55, 11.9, .65, 30, LIME, True)
    box(problem,
        "Enterprise users, servers and guests need different access.\n"
        "A firewall rule is only useful if permitted traffic works and denied traffic stops.\n"
        "TCP HTTPS and QUIC use different transports—test both explicitly.",
        .58, 2.6, 11.6, 2.8, 27, WHITE)
    footer(problem, "Question: can we enforce access policy while preserving authorized application traffic?", True)
    notes(problem, "Motivation drawn from docs/project-proposal.pdf, sections 4–5 and 9. "
          "Keep functional policy correctness separate from performance measurements.")

    replace(risks.shapes[0], "01 // MOTIVATION")
    replace(risks.shapes[1], "Why Segmentation Matters", 30)
    for p in risks.shapes[2].text_frame.paragraphs:
        for r in p.runs:
            r.font.size = Pt(28)
    normalize_bullets(risks.shapes[2])
    notes(risks, "Original four team-written risk statements retained. "
          "Source: original 455 Template.pptx, slide 4; proposal motivation and risk sections.")

    replace(objectives.shapes[0], "02 // OBJECTIVES")
    objective_corrections = {
        "Implement four isolated network segments":
            "Implement four routed network segments with role-based firewall policies",
        "Investigate TCP and UDP firewalls policies":
            "Investigate TCP HTTPS and HTTP/3 over QUIC under firewall policies",
    }
    for p in objectives.shapes[2].text_frame.paragraphs:
        if p.text in objective_corrections:
            new_text = objective_corrections[p.text]
            p.runs[0].text = new_text
            for r in p.runs[1:]:
                r.text = ""
        for r in p.runs:
            r.font.size = Pt(26)
    normalize_bullets(objectives.shapes[2])
    notes(objectives, "Original five team objectives retained with two requested technical wording corrections: "
          "routed segments with role-based firewall policies, and TCP HTTPS / HTTP/3 over QUIC. "
          "Four segments refers to IT, servers, "
          "management and guest. The evaluated implementation uses separate untagged Docker bridges, "
          "not an 802.1Q trunk. Source: original slide 5; compose.yaml; docs/RUNTIME-RESULTS.md.")

    replace(architecture.shapes[0], "03 // IMPLEMENTED TOPOLOGY")
    box(architecture, "Docker adaptation • four untagged bridges", .55, 1.65, 12, .5, 24, BLUE, True)
    box(architecture, "Linux router / iptables\n.1 gateway on each subnet", 4.25, 2.42, 4.9, .9, 23,
        WHITE, True, fill=BLUE)
    for x, name, subnet, endpoint in [
        (.55, "IT", "10.10.10.0/24", "Client .10"),
        (3.7, "SERVERS", "10.10.20.0/24", "Web .10 / iperf .11"),
        (6.85, "MANAGEMENT", "10.10.30.0/24", "Client .10"),
        (10, "GUEST", "10.10.40.0/24", "Client .10"),
    ]:
        box(architecture, "│", x+1.4, 3.5, .3, .7, 30, BLUE)
        box(architecture, name, x, 4.25, 2.85, .45, 20, BLUE, True)
        box(architecture, subnet+"\n"+endpoint, x, 4.9, 2.85, 1, 19)
    box(architecture, "─" * 57, 1.8, 3.3, 10, .4, 20, BLUE, font="Menlo")
    footer(architecture, "No tagged VLANs, OPNsense or WAN client tested. No host bridge IPv4 gateway or router default route.")
    notes(architecture, "Source: compose.yaml, router/scripts/, docs/REPORT-NOTES.md, "
          "artifacts/diagnosis/fix-invariants.txt. Diagram depicts source configuration; "
          "evaluation and captures establish observed behavior. Docker adaptation differs from the proposed VM topology.")

    replace(methods.shapes[0], "Workloads and Measurement Method")
    for y, label, body in [
        (1.55, "HTTP / APPLICATION", "Fresh connections; 8 MiB per transfer; HTTP/1.1, HTTP/2 and HTTP/3.\nRecord negotiated version, bytes, TTFB and application throughput."),
        (3.05, "TCP + UDP / TRANSPORT", "iperf: one stream, five seconds. UDP offers 10 Mbit/s.\nRecord receiver throughput, UDP loss and jitter separately."),
        (4.55, "REPETITIONS / OWNERSHIP", "IT + management: five trials per allowed cell; denied cells: three.\nWarren: performance monitoring, packet evidence and interpretation."),
    ]:
        box(methods, label, .58, y, 12, .35, 16, LIME, True)
        box(methods, body, .58, y+.48, 12, .9, 22, WHITE)
    footer(methods, "Policies ran serially: baseline → segmented → block-quic. Descriptive results; no significance claim.", True)
    notes(methods, f"Source: {DATA}/metadata.json, results.csv and raw command JSON; "
          "docs/RUNTIME-RESULTS.md. Host Apple M4, 10 CPUs, 24 GiB RAM; Docker VM 10 CPUs, "
          "16,748,421,120 bytes allocated memory. UDP raw test_start reports 1,448-byte payloads. "
          "No dedicated warm-up, randomized crossover or controlled host background load. "
          "Fresh-connection TTFB is not a pure path RTT. Demo short responses differ from evaluation 8 MiB workload.")

    box(policy, "Policy Matrix", .55, .45, 12, .75, 30, WHITE, True)
    box(policy, "Expected behavior for the measured endpoints", .58, 1.32, 12, .5, 22, "A1A1AA")
    grid(policy, ["Source → service", "Baseline", "Segmented", "Block-quic"], [
        ["IT / mgmt → TCP 443", "Allow", "Allow", "Allow"],
        ["IT / mgmt → UDP 443", "Allow", "Allow", "Deny"],
        ["IT / mgmt → TCP 80", "308 redirect", "Deny", "Deny"],
        ["IT / mgmt → iperf", "Allow", "Allow", "Allow"],
        ["Guest → tested services", "Deny", "Deny", "Deny"],
    ], [5.2, 2.25, 2.25, 2.25], size=20, dark=True)
    footer(policy, "Baseline is not an unrestricted network: guest denial remains in every policy.", True)
    notes(policy, "Source: router policy scripts, evaluation.py expected outcomes and "
          f"{DATA}/results.csv. iperf TCP and UDP workloads use the iperf server at 10.10.20.11; "
          "guest UDP attempts fail to establish the TCP control channel and yield no UDP loss percentage.")

    # Clone the unfilled original architecture scaffold, not the now-populated slide.
    # Reuse the saved, unfilled XML through a shape-access proxy.
    scaffold_source = Slide(scaffold, architecture.part)

    diagnosis = white_slide(prs, scaffold_source, "Original HTTPS Failure → Repair", "05 // TROUBLESHOOTING")
    for x, label, text in [
        (.55, "BEFORE", "Client sent SYN + retry.\nRouter forwarding stayed at zero.\nHost isolation DROP: 46 → 48."),
        (6.9, "AFTER", "Changed lab bridge settings.\nRemoved router default route.\nTCP handshake reached the server."),
    ]:
        box(diagnosis, label, x, 1.8, 5.8, .4, 18, BLUE, True)
        box(diagnosis, text, x, 2.5, 5.8, 2.2, 25)
    box(diagnosis, "Root cause: a Docker host bridge-path drop before the lab router.",
        .55, 5.12, 12, .85, 25, BLUE, True)
    footer(diagnosis, "Default DROP and guest denial stayed intact. The repair changes host-isolation semantics.")
    notes(diagnosis, "Before: artifacts/diagnosis/before-it-client.pcap frames 1–2 and "
          "artifacts/diagnosis/host-evidence.txt: DOCKER-ISOLATION-STAGE-1 counter 46→48; "
          "router forwarding counters zero, local Caddy service works. Empty router/web captures alone "
          "are not conclusive because initial capture readiness was not explicitly checked. "
          "Fix: replace internal:true with inhibit_ipv4:true and enable_ip_masquerade:false on lab bridges; "
          "remove router default route. After: artifacts/diagnosis-20261209T035405Z/router.pcap "
          "frames 1/3/5 (SYN/SYN-ACK/ACK). This is a routed teaching lab, not a boundary against "
          "host administrators or NET_ADMIN endpoints. Source: docs/REPORT-NOTES.md.")

    outcomes = white_slide(prs, scaffold_source, "All 222 Trials Matched Policy", "06 // FUNCTIONAL RESULTS")
    for x, number, label in [
        (.55, "150 / 150", "Authorized successes"),
        (4.8, "72 / 72", "Expected denials"),
        (9.05, "20 / 20", "Real HTTP/3 transfers"),
    ]:
        box(outcomes, number, x, 1.9, 4, .8, 38, BLUE, True)
        box(outcomes, label, x, 2.85, 4, .6, 19)
    box(outcomes,
        "Block-quic: 20 TCP HTTPS successes; all 6 authorized HTTP/3 attempts denied.\n"
        "Every permitted HTTP/3 transfer negotiated version 3 and returned 8,388,608 bytes.\n"
        "Zero skips, fallbacks, unexpected successes or allowed-path timeouts.",
        .55, 4.0, 12.2, 2, 23)
    footer(outcomes, "Expected denials are correct policy outcomes—not successful connections.")
    notes(outcomes, f"Source: {DATA}/results.csv, results.json, validation.json; deliverables/summary.json. "
          "Denials: 54 guest + 6 authorized HTTP/3 under block-quic + 12 authorized TCP/80 controls. "
          "20 successful HTTP/3 trials span IT and management under baseline and segmented. "
          "Block-quic TCP successes = 10 HTTP/1.1 + 10 HTTP/2. Offline corrected-classifier revalidation passed 222/222.")

    latency = white_slide(prs, scaffold_source, "Fresh-Connection TTFB", "07 // WARREN · PERFORMANCE")
    box(latency, "IT client medians • milliseconds • n = 5 per successful cell",
        .55, 1.6, 12, .5, 22, MUTED)
    grid(latency, ["Application", "Baseline", "Segmented", "Block-quic"],
         [[name, *metric(1, protocol)] for name, protocol in
          [("HTTP/1.1", "http1.1"), ("HTTP/2", "http2"), ("HTTP/3", "http3")]],
         [4.7, 2.4, 2.4, 2.4], y=2.4, row_h=.78, size=25)
    box(latency, "These small samples describe this host and workload.\n"
        "They do not establish statistical firewall overhead or general protocol superiority.",
        .55, 5.65, 12.2, 1, 21, BLUE, True)
    footer(latency, "TTFB includes fresh-connection/application work; it is not pure path RTT. Full client tables accompany the deck.")
    notes(latency, f"Source: deliverables/metric-01.csv and {DATA}/results.csv. "
          "Cells are medians computed from five serial observations, IT client only; management results "
          "remain in the CSV. Fixed policy order, no randomization, no dedicated warm-up, uncontrolled "
          "host load. Denied HTTP/3 is not plotted as zero milliseconds.")

    throughput = white_slide(prs, scaffold_source, "Throughput and UDP Loss", "08 // WARREN · PERFORMANCE")
    box(throughput, "IT medians • n = 5 per successful cell • keep measurement layers separate",
        .55, 1.55, 12.2, .6, 20, MUTED)
    grid(throughput, ["Metric", "Baseline", "Segmented", "Block-quic"], [
        ["HTTP/1.1 · Mbit/s", *metric(3, "http1.1")],
        ["HTTP/3 · Mbit/s", *metric(3, "http3")],
        ["TCP iperf receiver · Gbit/s", *metric(4, "iperf_tcp", .001)],
    ], [4.7, 2.4, 2.4, 2.4], y=2.25, row_h=.7, size=22)
    box(throughput, "UDP: 0 / 129,554 datagrams lost across 30 authorized trials.",
        .55, 5.23, 12.1, .55, 24, BLUE, True)
    box(throughput, "10 Mbit/s offered for 5 s, one stream: no observed loss at light load.\n"
        "The 78–79 Gbit/s TCP path is virtual memory/networking—not physical NIC capacity.",
        .55, 5.97, 12.2, .8, 19)
    footer(throughput, "HTTP application throughput is not TCP iperf throughput. Guest UDP control failures provide no UDP loss rate.")
    notes(throughput, f"Source: deliverables/metric-03.csv, metric-04.csv, metric-06.csv; {DATA}/results.csv "
          "and receiver raw iperf JSON. HTTP/3 IT medians below HTTP/1.1 here do not establish a general "
          "QUIC penalty. UDP 1,448-byte payloads, 30 allowed trials, 129,554 receiver datagrams, zero lost. "
          "UDP jitter is a separate measurement in metric-07.csv; saturation and QUIC wire loss were not measured.")

    evidence = white_slide(prs, scaffold_source, "Packets Corroborate Enforcement", "09 // WARREN · PACKET EVIDENCE")
    grid(evidence, ["Capture", "Frames", "Observed behavior"], [
        ["baseline.pcap", "31–34", "IT QUIC Initial, both directions"],
        ["segmented.pcap", "37–40", "IT QUIC Initial, both directions"],
        ["segmented.pcap", "129–133", "Guest TCP / QUIC: ingress only"],
        ["block-quic.pcap", "33–34", "IT QUIC: ingress only"],
        ["block-quic.pcap", "1 / 3 / 5", "TCP HTTPS handshake still routed"],
    ], [3.55, 2.0, 6.7], y=1.9, row_h=.65, size=20)
    box(evidence, "18 / 18 demo probes passed with matching ACCEPT / DROP deltas.",
        .55, 6.05, 12, .6, 23, BLUE, True)
    footer(evidence, "QUIC packets establish transport evidence; negotiated HTTP version + complete bytes establish HTTP/3 success.")
    notes(evidence, f"All listed demo captures are in {DEMO}/. Frame index source: {PACKETS}. "
          "Router any captures contain ingress/egress duplicates: not proof of retransmission. "
          "All three demo captures stopped with zero kernel capture drops. No QUIC application decryption "
          "or reliable QUIC wire-loss estimate. Allowed probes: ACCEPT delta plus ingress, egress and reply; "
          "denied: DROP delta plus ingress only and no successful client application response. "
          "12 additional guest ICMP isolation probes passed in artifacts/isolation-20261209T040642239119Z/results.json.")

    limits = white_slide(prs, scaffold_source, "Scope, Limits and Short Demo", "10 // CONCLUSION")
    for y, label, body in [
        (1.7, "WHAT WE ESTABLISHED", "A working Docker adaptation with verified TCP / QUIC policy behavior\nand reproducible application, transport and packet evidence."),
        (3.25, "WHAT REMAINS OPEN", "VirtualBox / OPNsense / tagged VLANs / WAN were not tested.\nInstructor acceptance of the substitution remains unresolved."),
        (4.8, "DEMO IN THREE STEPS", "Run python3 demo.py → inspect all 18 verdicts → open the three pcaps.\nCompare allowed QUIC with block-quic while TCP HTTPS still works."),
    ]:
        box(limits, label, .55, y, 12, .35, 17, BLUE, True)
        box(limits, body, .55, y+.45, 12.1, 1, 23)
    footer(limits, "Next experiment: randomized repeats, controlled host load, saturation / injected loss, then validated VM equivalence.")
    notes(limits, "Source: docs/DEMO.md; docs/RUNTIME-RESULTS.md; docs/project-proposal.pdf. "
          "Demo shown as a rehearsal procedure, not executed during slide editing. Existing normal entry point "
          f"passed 18 probes in {DEMO}/. Additional isolation probes are separate from performance loss measurements. "
          "Missing VM disks, absent trunk/external client and guest .30 vs .40 addressing conflict remain; "
          "broad VM LAN rules must be resolved before equivalent VM trials. No VM timing/security results. "
          "The measured setup establishes neither physical-network rates nor statistical significance.")

    replace(closing.shapes[2], "Verified boundaries. Reproducible evidence.", 16)
    closing.shapes[2].left = Inches(3.4)
    closing.shapes[2].width = Inches(7)
    replace(closing.shapes[3], "Secure Net  //  Warren · Ivan · Logan", 13)
    closing.shapes[3].left = Inches(3.65)
    closing.shapes[3].width = Inches(6.5)
    # Original closing title extends outside canvas; keep visual design, fix its bounds.
    closing.shapes[1].left = Inches(.35)
    closing.shapes[1].width = Inches(12.6)
    notes(closing, "Conclusion: authorized traffic worked and expected denials were verified in the Docker adaptation. "
          "Discuss limitations rather than treating the virtual-path throughput as physical network performance. "
          "Team attribution preserved; generic contact removed.")

    ordered = [title, problem, risks, objectives, architecture, methods, policy,
               diagnosis, outcomes, latency, throughput, evidence, limits, closing]
    ids = list(prs.slides._sldIdLst)
    by_part = {prs.part.related_part(e.rId): e for e in ids}
    for e in ids:
        prs.slides._sldIdLst.remove(e)
    for s in ordered:
        prs.slides._sldIdLst.append(by_part[s.part])
    # Shape IDs are slide-local in OOXML, but QuickLook's HTML/SVG conversion
    # can leak rendering resources across slides. Make IDs and names globally
    # unique without changing cover geometry, fills, image or text.
    for slide_index, slide in enumerate(ordered, 1):
        for shape_index, shape in enumerate(slide.shapes, 1):
            nv = shape._element.xpath(".//p:cNvPr")[0]
            nv.set("id", str(slide_index * 1000 + shape_index))
            nv.set("name", f"SecureNet-S{slide_index:02}-Shape{shape_index:02}")
    prs.save(OUTPUT)

    # Normalize all run, theme, master and layout font references. This prevents
    # Keynote warning about missing fonts even in unused original template layouts.
    font_changes = {}
    with ZipFile(OUTPUT) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    for name, data in list(parts.items()):
        if not name.endswith(".xml"):
            continue
        def substitute(match):
            old = match.group(1).decode()
            if not old or old.startswith("+"):
                return match.group(0)
            new = "Menlo" if old == "Menlo" or "Mono" in old else "Arial"
            if old != new:
                font_changes[old] = new
            return f'typeface="{new}"'.encode()
        parts[name] = re.sub(rb'typeface="([^"]*)"', substitute, data)
    with ZipFile(OUTPUT, "w", ZIP_DEFLATED) as z:
        for name, data in parts.items():
            z.writestr(name, data)

    check = Presentation(OUTPUT)
    texts = ["\n".join(sh.text for sh in s.shapes if sh.has_text_frame) for s in check.slides]
    assert len(check.slides) == 14
    assert "By: Warren Christian, Ivan Romero, Logan Pooran" in texts[0]
    pristine = Presentation(SOURCE)
    expected_objectives = pristine.slides[4].shapes[2].text
    for before, after in objective_corrections.items():
        expected_objectives = expected_objectives.replace(before, after)
    assert check.slides[3].shapes[2].text == "\n".join("• " + t for t in expected_objectives.split("\n"))
    assert check.slides[2].shapes[2].text == "\n".join(
        "• " + t for t in pristine.slides[3].shapes[2].text.split("\n"))
    assert not any(word in "\n".join(texts) for word in ["company.io", "LOGO / MONOGRAM", "DECK SERIES"])
    assert all(s.notes_slide.notes_text_frame.text.strip() for s in check.slides)
    shape_ids = [sh.shape_id for s in check.slides for sh in s.shapes]
    assert len(shape_ids) == len(set(shape_ids))
    for index in [2, 3]:
        for p in check.slides[index].shapes[2].text_frame.paragraphs:
            assert p._p.pPr.get("indent") == "0"
            assert p._p.pPr.get("marL") == "0"
            assert not p._p.xpath(".//a:buChar")
    assert digest(SOURCE) == EXPECTED_HASH
    with ZipFile(OUTPUT) as z:
        assert z.testzip() is None
        fonts = sorted({e.attrib["typeface"] for n in z.namelist() if n.endswith(".xml")
                        for e in ET.fromstring(z.read(n)).iter() if e.attrib.get("typeface")})
    assert set(fonts) <= {"Arial", "Menlo"}
    mapping = [
        (1, 1, "Retained split title, terminal image, team credit; replaced placeholder labels."),
        (2, 2, "Filled navy problem slide."),
        (3, 4, "Retained risk content; filled missing title."),
        (4, 5, "Retained five team objectives; clarified routed/role-based segmentation and TCP HTTPS / HTTP/3 wording."),
        (5, 6, "Filled original architecture slide with editable Docker topology."),
        (6, 3, "Repurposed duplicate navy problem slide as workload/method slide."),
        (7, 7, "Filled original blank navy slide with policy matrix."),
        (8, None, "Original white layout: HTTPS failure, root cause and repair."),
        (9, None, "Original white layout: measured outcome denominators."),
        (10, None, "Original white layout: measured TTFB table."),
        (11, None, "Original white layout: measured throughput and UDP loss."),
        (12, None, "Original white layout: packet frame references."),
        (13, None, "Original white layout: limits, conclusion and short demo."),
        (14, 8, "Retained black/lime closing; removed generic company contact."),
    ]
    (EVIDENCE / "changed-slide-map.md").write_text(
        "# Existing-template slide map\n\n"
        "| Final | Original | Change |\n|---|---|---|\n" +
        "".join(f"| {new} | {old or 'Added'} | {change} |\n" for new, old, change in mapping) +
        "\nAll original slides retained. Original background/layout/master relationships and decorative "
        "cover/closing decorative shapes are retained. Six added slides clone the original white architecture scaffold, "
        "omitting its unused blank body. Shape IDs/names are globally unique to avoid cross-slide QuickLook rendering collisions. "
        "Risk/objective bullets use explicit glyphs and zero indentation at a safe left margin. "
        "No generated standalone presentation was imported.\n\n"
        "## Fonts\nOriginal Syne, Plus Jakarta Sans, Calibri and theme fallback families are normalized "
        "to installed Arial; new diagram line glyphs use installed Menlo. This is a compatibility "
        "substitution, not a claim of exact font-metric equivalence. Original colors, contrast, "
        "weight and title/body hierarchy remain. All package font references are Arial or Menlo.\n\n"
        "## Rendering\nStructural checks passed. Native Keynote export and actual-slide visual review "
        "are delegated to the primary session; no approximation PDF was generated.\n")
    sources = [SOURCE, ROOT / "docs/RUNTIME-RESULTS.md", ROOT / "docs/project-proposal.pdf",
               ROOT / "deliverables/summary.json", ROOT / DATA / "results.csv",
               ROOT / DATA / "results.json", *sorted((ROOT / "deliverables").glob("metric-*.csv"))]
    (EVIDENCE / "structural-checks.json").write_text(json.dumps({
        "output": str(OUTPUT), "sha256": digest(OUTPUT), "slide_count": 14,
        "original_slide_count": 8, "added_slides": 6, "all_original_slides_retained": True,
        "placeholder_contact_removed": True, "team_credit_retained": True,
        "all_slides_have_source_notes": True, "font_references": fonts,
        "shape_ids_globally_unique": True, "explicit_bullets_zero_indent": True,
        "font_substitutions": font_changes, "zip_integrity": "pass",
        "source_unchanged": True, "native_visual_check": "pending primary session",
        "sources": {str(p.relative_to(ROOT)): digest(p) for p in sources},
        "slide_text": {str(i+1): text for i, text in enumerate(texts)},
    }, indent=2))
    print(json.dumps({"output": str(OUTPUT), "slides": len(check.slides),
                      "sha256": digest(OUTPUT), "fonts": fonts}, indent=2))


if __name__ == "__main__":
    main()
