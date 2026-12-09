#!/usr/bin/env python3
"""Local, evidence-driven report builder. No network or lab commands are run.

The built-in mapping matches evaluation.py. Optional override mapping keys:
group_columns (list), status_column, statuses (raw ->
success/failure/error/skipped), metrics (list of {column,label,unit,multiplier}).
Groups must preserve policy, client, protocol and workload distinctions.
Only explicitly supplied numeric metrics are summarized; no inference or imputation.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
from pathlib import Path
import re
import statistics
import struct
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent
TITLE = "Enterprise Network Segmentation, Firewall Automation, and QUIC Security"
OUTCOMES = ("success", "failure", "error", "skipped")
HTTP = ["http1.1", "http2", "http3"]
DEFAULT_MAPPING = {
    "group_columns": ["policy", "source", "protocol", "expected"],
    "status_column": "outcome",
    "statuses": {"allowed": "success", "unexpected_success": "success",
                 "network_nonresponse": "failure", "tool_error": "error",
                 "invalid_measurement": "error", "harness_timeout": "error"},
    "metrics": [
        {"column": "ttfb_s", "label": "Fresh-connection TTFB", "unit": "ms", "multiplier": 1000, "protocols": HTTP},
        {"column": "total_s", "label": "Full fixture completion time", "unit": "ms", "multiplier": 1000, "protocols": HTTP},
        {"column": "application_throughput_Bps", "label": "Application throughput", "unit": "Mbit/s", "multiplier": 8e-6, "protocols": HTTP},
        {"column": "tcp_receiver_bps", "label": "TCP iperf receiver throughput", "unit": "Mbit/s", "multiplier": 1e-6, "protocols": ["iperf_tcp"]},
        {"column": "tcp_sender_bps", "label": "TCP iperf sender throughput", "unit": "Mbit/s", "multiplier": 1e-6, "protocols": ["iperf_tcp"]},
        {"column": "udp_loss_percent", "label": "UDP receiver packet loss", "unit": "%", "protocols": ["iperf_udp"]},
        {"column": "udp_jitter_ms", "label": "UDP receiver jitter", "unit": "ms", "protocols": ["iperf_udp"]},
        {"column": "udp_receiver_bps", "label": "UDP receiver throughput", "unit": "Mbit/s", "multiplier": 1e-6, "protocols": ["iperf_udp"]},
    ],
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_evaluation(csv_path, mapping_path):
    """Validate explicit schema mapping before producing any artifacts."""
    mapping = json.loads(mapping_path.read_text()) if mapping_path else DEFAULT_MAPPING
    groups = mapping.get("group_columns")
    metrics = mapping.get("metrics")
    statuses = mapping.get("statuses")
    if not isinstance(groups, list) or not groups or len(set(groups)) != len(groups):
        raise ValueError("group_columns must be a nonempty list of unique CSV fields")
    if not isinstance(metrics, list) or not isinstance(statuses, dict) or not statuses:
        raise ValueError("metrics list and explicit statuses mapping are required")
    if any(status not in OUTCOMES for status in statuses.values()):
        raise ValueError(f"Status mapping values must be one of {OUTCOMES}")
    required = set(groups) | {mapping["status_column"]}
    metric_names = []
    for metric in metrics:
        required.add(metric["column"])
        metric_names.append(metric["column"])
        if not metric.get("label") or not metric.get("unit"):
            raise ValueError("Each metric requires an explicit label and unit")
        multiplier = metric.get("multiplier", 1)
        if not isinstance(multiplier, (int, float)) or not math.isfinite(multiplier) or multiplier <= 0:
            raise ValueError("Metric multipliers must be finite positive numbers")
    if len(set(metric_names)) != len(metric_names):
        raise ValueError("Duplicate metric columns")
    with csv_path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"CSV missing columns: {sorted(missing)}")
        records = []
        for line, row in enumerate(reader, 2):
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"Malformed CSV row {line}")
            group = tuple(row[key].strip() for key in groups)
            if not all(group):
                raise ValueError(f"Missing group value at CSV row {line}")
            raw_status = row[mapping["status_column"]].strip()
            if raw_status not in statuses:
                raise ValueError(f"Unmapped status {raw_status!r} at CSV row {line}")
            values = {}
            for metric in metrics:
                raw = row[metric["column"]].strip()
                if not raw:
                    continue
                value = float(raw) * metric.get("multiplier", 1)
                if not math.isfinite(value) or value < 0:
                    raise ValueError(f"Invalid {metric['column']} at CSV row {line}")
                values[metric["column"]] = value
            records.append({"group": group, "status": statuses[raw_status], "values": values})
    if not records:
        raise ValueError("Evaluation CSV contains no records; no report generated")
    return mapping, records


def metric_group(mapping, group, metric):
    values = dict(zip(mapping["group_columns"], group))
    return (values.get("expected", "allow") == "allow"
            and (not metric.get("protocols") or values.get("protocol") in metric["protocols"]))


def summarize(mapping, records):
    results = []
    for group in sorted({record["group"] for record in records}):
        subset = [record for record in records if record["group"] == group]
        counts = {status: sum(r["status"] == status for r in subset) for status in OUTCOMES}
        attempted = len(subset) - counts["skipped"]
        result = dict(zip(mapping["group_columns"], group))
        result.update(counts)
        result["attempted"] = attempted
        result["success_pct"] = 100 * counts["success"] / attempted if attempted else None
        result["metrics"] = {}
        for metric in mapping["metrics"]:
            values = [
                r["values"][metric["column"]] for r in subset
                if r["status"] == "success" and metric["column"] in r["values"]
            ]
            result["metrics"][metric["column"]] = {
                "n": len(values),
                "mean": statistics.mean(values) if values else None,
                "median": statistics.median(values) if values else None,
                "min": min(values) if values else None,
                "max": max(values) if values else None,
                "sample_sd": statistics.stdev(values) if len(values) > 1 else None,
            }
        results.append(result)
    return results


def fmt(value):
    return "N/A" if value is None else f"{value:.4g}" if isinstance(value, float) else str(value)


def numeric_findings(summary):
    """Describe observations and denominators without turning denials into errors."""
    allowed = [row for row in summary if row["expected"] == "allow"]
    denied = [row for row in summary if row["expected"] == "deny"]

    def fraction(rows, outcome):
        numerator = sum(row[outcome] for row in rows)
        denominator = sum(row["attempted"] for row in rows)
        percent = f"{100 * numerator / denominator:.1f}%" if denominator else "N/A"
        return f"{numerator}/{denominator} ({percent})"

    outcomes = [
        f"Authorized connection success: {fraction(allowed, 'success')}.",
        f"Expected-deny nonresponse: {fraction(denied, 'failure')}; corroborate with captures/counters.",
        f"Unexpected authorized nonresponse: {sum(row['failure'] for row in allowed)}; "
        f"unexpected denied connection success: {sum(row['success'] for row in denied)}.",
        f"Execution/measurement errors: {sum(row['error'] for row in summary)}; "
        f"skipped trials: {sum(row['skipped'] for row in summary)}.",
    ]
    http3 = [row for row in allowed if row["protocol"] == "http3"]
    blocked_http3 = [row for row in denied if row["protocol"] == "http3"
                     and row["policy"] == "block-quic" and row["source"] != "guest-client"]
    tcp_control = [row for row in allowed if row["protocol"] in ("http1.1", "http2")
                   and row["policy"] == "block-quic"]
    protocols = [
        f"Verified HTTP/3 full-fixture success when allowed: {fraction(http3, 'success')}.",
        f"Authorized-client HTTP/3 nonresponse under block-QUIC: {fraction(blocked_http3, 'failure')}.",
        f"TCP HTTPS success under block-QUIC: {fraction(tcp_control, 'success')}.",
        "These are observed outcomes on this host, not statistical significance or proof of causality.",
    ]
    return outcomes, protocols


def md_table(headers, rows):
    def cell(value):
        return fmt(value).replace("|", "\\|").replace("\n", " ")
    return "\n".join([
        "| " + " | ".join(map(cell, headers)) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
        *["| " + " | ".join(map(cell, row)) + " |" for row in rows],
    ])


def write_tables(out, mapping, summary):
    groups = mapping["group_columns"]
    headers = groups + list(OUTCOMES) + ["attempted", "success_pct"]
    rows = [[result[key] for key in headers] for result in summary]
    sections = [
        "## Observed connection outcomes",
        "Success/failure describe connection outcomes. Failure in an expected-deny row "
        "is observed nonresponse, not independently proven firewall enforcement. "
        "Execution errors are separate and remain in the attempted denominator.",
        md_table(headers, rows),
    ]
    tables = [("connection-outcomes", headers, rows)]
    for index, metric in enumerate(mapping["metrics"], 1):
        stats = ["n", "mean", "median", "min", "max", "sample_sd"]
        headers = groups + stats
        rows = [
            [result[key] for key in groups]
            + [result["metrics"][metric["column"]][stat] for stat in stats]
            for result in summary
            if metric_group(mapping, tuple(result[key] for key in groups), metric)
        ]
        sections += [
            f"## {metric['label']} ({metric['unit']})",
            "Successful observations only; N/A denotes unavailable data, not zero.",
            md_table(headers, rows),
        ]
        tables.append((f"metric-{index:02d}", headers, rows))
    for name, headers, rows in tables:
        with (out / f"{name}.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(headers)
            writer.writerows(rows)
    return "\n\n".join(sections)


def architecture(out):
    """Source-defined topology, deliberately labeled as unverified by this figure."""
    blocks = [
        (30, "IT", "10.10.10.0/24", "Client .10"),
        (275, "Servers", "10.10.20.0/24", "Web .10 / iperf .11"),
        (520, "Management", "10.10.30.0/24", "Client .10"),
        (765, "Guest", "10.10.40.0/24", "Client .10"),
    ]
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1020" height="450" viewBox="0 0 1020 450">',
        '<rect width="1020" height="450" fill="#ffffff"/>',
        '<g font-family="Arial,sans-serif" text-anchor="middle" fill="#16324f">',
        '<text x="510" y="38" font-size="24">Docker adaptation: source-defined topology</text>',
        '<text x="510" y="68" font-size="15">Four untagged bridges; no OPNsense, VLAN trunk, or WAN test client</text>',
        '<rect x="340" y="105" width="340" height="85" rx="12" fill="#e8f3f4" stroke="#167b83"/>',
        '<text x="510" y="140" font-size="20">Linux router / policy scripts</text>',
        '<text x="510" y="168" font-size="14">.1 routed gateway; no host IPv4 gateway</text>',
    ]
    for x, label, subnet, endpoint in blocks:
        center = x + 110
        svg += [
            f'<path d="M510 190 V225 H{center} V260" fill="none" stroke="#167b83" stroke-width="2"/>',
            f'<rect x="{x}" y="260" width="220" height="110" rx="10" fill="#f1f5f9" stroke="#64748b"/>',
            f'<text x="{center}" y="290" font-size="20">{label}</text>',
            f'<text x="{center}" y="320" font-size="17">{subnet}</text>',
            f'<text x="{center}" y="347" font-size="15">{endpoint}</text>',
        ]
    svg += [
        '<text x="510" y="411" font-size="14">Source: compose.yaml and branch assessment. Links do not establish observed connectivity.</text>',
        "</g></svg>",
    ]
    (out / "architecture.svg").write_text("\n".join(svg))
    # Same topology as a local raster companion for PDF and PowerPoint embedding.
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(13.6, 6))
    ax.set_xlim(0, 1020)
    ax.set_ylim(450, 0)
    ax.axis("off")
    ax.text(510, 25, "Docker adaptation: source-defined topology", ha="center",
            fontsize=20, color="#16324f")
    ax.text(510, 58, "Four untagged bridges; no OPNsense, VLAN trunk, or WAN test client",
            ha="center", fontsize=12)
    ax.text(510, 145, "Linux router / policy scripts\n.1 routed gateway; no host IPv4 gateway",
            ha="center", va="center", fontsize=13,
            bbox={"boxstyle": "round,pad=1", "facecolor": "#e8f3f4", "edgecolor": "#167b83"})
    for x, label, subnet, endpoint in blocks:
        center = x + 110
        ax.plot([510, 510, center, center], [180, 225, 225, 278], color="#167b83", linewidth=1.5)
        ax.text(center, 315, f"{label}\n{subnet}\n{endpoint}", ha="center", va="center",
                fontsize=12, linespacing=1.6,
                bbox={"boxstyle": "round,pad=0.8", "facecolor": "#f1f5f9", "edgecolor": "#64748b"})
    ax.text(510, 418, "Source: compose.yaml and branch assessment. Links do not establish observed connectivity.",
            ha="center", fontsize=10)
    fig.tight_layout()
    image = out / "architecture.png"
    fig.savefig(image, dpi=160)
    plt.close(fig)
    return image


def make_plots(out, mapping, records):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    images = []
    for index, metric in enumerate(mapping["metrics"], 1):
        groups = sorted({record["group"] for record in records
                         if metric_group(mapping, record["group"], metric)})
        labels = [" / ".join(group[:-1]) if mapping["group_columns"][-1] == "expected"
                  else " / ".join(group) for group in groups]
        fig, ax = plt.subplots(figsize=(10, max(3.5, len(groups) * 0.48)))
        available = False
        maximum = 0
        for y, group in enumerate(groups):
            values = [
                record["values"][metric["column"]] for record in records
                if record["group"] == group and record["status"] == "success"
                and metric["column"] in record["values"]
            ]
            if values:
                available = True
                maximum = max(maximum, max(values))
                offsets = [y + (i - (len(values) - 1) / 2) * min(0.04, 0.5 / len(values))
                           for i in range(len(values))]
                ax.scatter(values, offsets, color="#167b83", s=28, alpha=0.75)
            else:
                ax.text(0, y, "No successful measurements", color="#64748b", va="center")
        ax.set_yticks(range(len(groups)), labels=labels)
        ax.set_xlabel(f"{metric['label']} ({metric['unit']})")
        ax.set_title("Observed trials · successful measurements only")
        ax.grid(axis="x", alpha=0.2)
        ax.ticklabel_format(axis="x", style="plain", useOffset=False)
        if metric["column"] == "udp_loss_percent":
            ax.set_xlim(0, max(1, maximum * 1.1))
        if not available:
            ax.set_xlim(0, 1)
            ax.set_xticks([])
        fig.tight_layout()
        stem = out / f"metric-{index:02d}"
        fig.savefig(stem.with_suffix(".svg"))
        fig.savefig(stem.with_suffix(".png"), dpi=160)
        plt.close(fig)
        images.append(stem.with_suffix(".png"))
    return images


def make_outcome_plots(out, mapping, records):
    """Do not combine expected denials with authorized connection success."""
    import matplotlib.pyplot as plt

    images = []
    for expected, target, title in [
        ("allow", "success", "Authorized connection success"),
        ("deny", "failure", "Expected-deny network nonresponse"),
    ]:
        selected = [record for record in records
                    if dict(zip(mapping["group_columns"], record["group"])).get("expected") == expected]
        groups = sorted({record["group"] for record in selected})
        # Split clients into separate panels/pages to keep long labels readable.
        for client in sorted({dict(zip(mapping["group_columns"], group))["source"] for group in groups}):
            subset = [group for group in groups
                      if dict(zip(mapping["group_columns"], group))["source"] == client]
            fig, ax = plt.subplots(figsize=(10, max(3.5, len(subset) * 0.4)))
            rates, labels = [], []
            for group in subset:
                trials = [record for record in selected if record["group"] == group
                          and record["status"] != "skipped"]
                matched = sum(record["status"] == target for record in trials)
                rates.append(100 * matched / len(trials) if trials else 0)
                values = dict(zip(mapping["group_columns"], group))
                labels.append(f"{values['policy']} / {values['protocol']} ({matched}/{len(trials)})")
            ax.barh(labels, rates, color="#167b83" if expected == "allow" else "#b7791f")
            ax.set_xlim(0, 105)
            ax.ticklabel_format(axis="x", style="plain", useOffset=False)
            ax.set_xlabel("Observed fraction (%)")
            ax.set_title(f"{title} · {client}")
            if expected == "deny":
                fig.text(0.5, 0.01, "Nonresponse is not by itself proof of firewall causality.",
                         ha="center", fontsize=9)
            fig.tight_layout(rect=(0, 0.04, 1, 1))
            path = out / f"outcomes-{expected}-{client}.png"
            fig.savefig(path, dpi=160)
            fig.savefig(path.with_suffix(".svg"))
            plt.close(fig)
            images.append((f"{title}: {client}", path))
    return images


def inline(text):
    return re.sub(r"`([^`]+)`", r'<font name="Courier">\1</font>', escape(text))


def render_report_pdf(path, markdown, images):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    styles["BodyText"].fontSize = 9
    styles["BodyText"].leading = 13
    story, paragraph, table = [], [], []
    image_lookup = {image.name: image for image in images}
    rendered_images = set()

    def add_image(image):
        item = Image(str(image))
        scale = min(499 / item.imageWidth, 650 / item.imageHeight)
        item.drawWidth, item.drawHeight = item.imageWidth * scale, item.imageHeight * scale
        story.extend([Spacer(1, 12), item])
        rendered_images.add(image.name)

    def flush_paragraph():
        if paragraph:
            story.append(Paragraph(inline(" ".join(paragraph)), styles["BodyText"]))
            paragraph.clear()

    def flush_table():
        if table:
            from copy import copy

            headers = table[0]
            wide = len(headers) == 10
            body = styles["BodyText"]
            widths = [499 / len(headers)] * len(headers)
            if wide:
                body = copy(body)
                body.name = "TableBody"
                body.fontSize = 7.5
                body.leading = 10
                if headers == ["policy", "source", "protocol", "expected",
                               "n", "mean", "median", "min", "max", "sample_sd"]:
                    widths = [65, 80, 50, 45, 22, 47, 47, 47, 47, 49]
                elif headers == ["policy", "source", "protocol", "expected",
                                 "success", "failure", "error", "skipped", "attempted", "success_pct"]:
                    widths = [65, 80, 50, 45, 35, 35, 30, 35, 49, 75]
            assert abs(sum(widths) - 499) < 0.001
            cells = [[Paragraph(inline(cell), body) for cell in row] for row in table]
            widget = Table(cells, colWidths=widths, repeatRows=1)
            widget.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8f3f4")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
                ("LEFTPADDING", (0, 0), (-1, -1), 4 if wide else 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4 if wide else 6),
            ]))
            story.extend([Spacer(1, 8), widget, Spacer(1, 8)])
            table.clear()

    for line in markdown.splitlines() + [""]:
        if line.startswith("|"):
            flush_paragraph()
            if not re.fullmatch(r"[\s|:-]+", line):
                table.append(re.split(r"(?<!\\)\|", line.strip("|")) )
                table[-1] = [cell.strip().replace("\\|", "|") for cell in table[-1]]
            continue
        flush_table()
        if not line:
            flush_paragraph()
        elif line.startswith("!["):
            flush_paragraph()
            match = re.search(r"\]\(([^)]+)\)", line)
            if match and match.group(1) in image_lookup:
                add_image(image_lookup[match.group(1)])
        elif line.startswith("#"):
            flush_paragraph()
            level = len(line) - len(line.lstrip("#"))
            story.append(Paragraph(inline(line.lstrip("# ")), styles["Title" if level == 1 else "Heading2"]))
        else:
            paragraph.append(line)
    for image in images:
        if image.name not in rendered_images:
            add_image(image)
    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=48, rightMargin=48,
                      topMargin=42, bottomMargin=42, title=TITLE,
                      author="Warren Christian / SecureNet team").build(story)


def make_slides(out, summary, mapping, images, outcome_images, architecture_image):
    from pptx import Presentation
    from pptx.util import Inches, Pt
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen import canvas
    from reportlab.platypus import Paragraph

    outcomes, protocols = numeric_findings(summary)
    slides = [
        ("SecureNet: segmentation and protocol evaluation", [
            "Warren Christian · Performance and Monitoring",
            "Local Docker adaptation of the team's VM proposal",
            "Evidence-driven measurements; VM completion remains separate",
        ], None),
        ("Research questions", [
            "Do authorized clients connect while guests remain isolated?",
            "Does UDP/443 blocking affect verified HTTP/3 while TCP HTTPS works?",
            "What performance is measured under each tested policy?",
        ], None),
        ("Architecture and proposal reconciliation", [
            "IT .10 / server .20 / management .30 / guest .40 subnets",
            "Four untagged Docker bridges and Linux routing container",
            "Proposed OPNsense, tagged trunk and external client are not demonstrated",
            "VM disks missing; VM guest .30 conflicts with proposed .40",
        ], None),
        ("Routed teaching-lab architecture", [], architecture_image),
        ("Methods and evidence", [
            "Positive controls before negative tests; preserve negotiated protocol",
            "Explicit CSV mapping, real UTC timestamps, input SHA-256 manifest",
            "Failures, execution errors and skipped trials counted separately",
            "Response time is not RTT; TCP retransmits are not packet-loss percent",
        ], None),
        ("Observed connection outcomes", outcomes, None),
        ("HTTP/3 and TCP control findings", protocols, None),
    ]
    slides += [
        ("Original failure and repair evidence", [
            "Original observation: client SYN; router/web captures empty",
            "Routes and local Caddy HTTP/2 control were working",
            "Host isolation DROP counter increased 46 to 48 during failed curl",
            "Bridge options changed; router default route removed; policy unchanged",
            "Post-fix handshake at all three capture points; see runtime update",
        ], None),
        ("Limitations and next steps", [
            "Docker results do not establish VirtualBox/OPNsense behavior",
            "HTTP/3 and loss claims require explicit measured evidence",
            "Shared-host scheduling and short workloads limit generalization",
            "Obtain VM disks/recipe; reconcile addressing and policy; repeat controls",
        ], None),
        ("Demonstration and source trail", [
            "Show architecture, routes, rules, positive/negative controls and captures",
            "Trace CSV rows through tables and plots; check manifest hashes",
            "Sources: proposal pp. 1–5; branch assessment; compose and policy scripts",
            "Consult final-report.md for references and runtime completion status",
        ], None),
    ]
    for metric, image in zip(mapping["metrics"], images):
        slides.append((f"Appendix: {metric['label']} ({metric['unit']})", [], image))
    for title, image in outcome_images:
        slides.append((f"Appendix: {title}", [], image))
    presentation = Presentation()
    presentation.slide_width, presentation.slide_height = Inches(13.333), Inches(7.5)
    pdf = canvas.Canvas(str(out / "presentation.pdf"), pagesize=(960, 540))
    style = ParagraphStyle("slide", fontName="Helvetica", fontSize=20, leading=28)
    for number, (title, bullets, image) in enumerate(slides, 1):
        slide = presentation.slides.add_slide(presentation.slide_layouts[6])
        title_box = slide.shapes.add_textbox(Inches(0.55), Inches(0.35), Inches(12.2), Inches(0.9))
        title_box.text_frame.text = title
        title_box.text_frame.paragraphs[0].font.size = Pt(28)
        title_box.text_frame.word_wrap = True
        pdf.setFillColorRGB(0.086, 0.196, 0.31)
        heading = Paragraph(escape(title), ParagraphStyle("title", fontSize=28, leading=32))
        _, height = heading.wrap(880, 90)
        heading.drawOn(pdf, 40, 510 - height)
        if image:
            width, height = struct.unpack(">II", image.read_bytes()[16:24])
            scale = min(12 / width, 5.1 / height)
            slide.shapes.add_picture(str(image), Inches(0.65), Inches(1.4),
                                     width=Inches(width * scale), height=Inches(height * scale))
            pdf.drawImage(str(image), 48, 55, width=864, height=370, preserveAspectRatio=True, anchor="c")
        else:
            frame = slide.shapes.add_textbox(Inches(0.65), Inches(1.65), Inches(12), Inches(4.9)).text_frame
            frame.word_wrap = True
            y = 405
            for index, bullet in enumerate(bullets):
                p = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
                p.text, p.font.size, p.space_after = bullet, Pt(22), Pt(18)
                paragraph = Paragraph(escape(bullet), style)
                _, height = paragraph.wrap(864, 400)
                paragraph.drawOn(pdf, 48, y - height)
                y -= height + 24
        pdf.setFont("Helvetica", 10)
        pdf.drawString(40, 22, f"SecureNet | Docker evaluation | {number}/{len(slides)}")
        pdf.showPage()
    pdf.save()
    presentation.save(str(out / "presentation.pptx"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--mapping", type=Path, help="Optional override; defaults to evaluation.py schema")
    parser.add_argument("--runtime-update", type=Path, required=True,
                        help="Verified fix/remaining failure, commands and evidence references in Markdown")
    parser.add_argument("--evidence", type=Path, action="append", default=[],
                        help="Additional evidence file to hash; repeat for diagnosis/demo receipts")
    parser.add_argument("--out", type=Path, default=ROOT / "deliverables")
    args = parser.parse_args()
    # Resolve and validate all supplied inputs before writing outputs.
    csv_path, runtime_path = (path.resolve(strict=True) for path in (args.csv, args.runtime_update))
    mapping_path = args.mapping.resolve(strict=True) if args.mapping else None
    out = args.out.resolve()
    if not out.is_relative_to(ROOT) or out == ROOT:
        parser.error("Output must be a dedicated directory inside this project")
    if out.exists() and any(out.iterdir()):
        parser.error("Output directory must be empty; choose a new build directory")
    mapping, records = load_evaluation(csv_path, mapping_path)
    metadata_path = csv_path.parent / "metadata.json"
    results_path = csv_path.parent / "results.json"
    metadata = json.loads(metadata_path.read_text())
    completed = json.loads(results_path.read_text())
    if completed.get("completed_trials") != len(records) or not completed.get("finished_utc"):
        parser.error("Evaluation completion marker and CSV count do not agree")
    runtime = runtime_path.read_text().strip()
    if not runtime:
        parser.error("runtime-update must explicitly state verified fix or unresolved status")
    sources = [
        ROOT / "docs/REPORT-NOTES.md", ROOT / "docs/project-proposal.pdf",
        ROOT / "docs/branch-assessment.md", ROOT / "docs/snapshot-manifest.json",
        ROOT / "compose.yaml", ROOT / "router/scripts/set-policy.sh",
        ROOT / "evaluation.py", ROOT / "requirements-deliverables.txt",
        Path(__file__), csv_path, runtime_path, metadata_path, results_path,
    ]
    if mapping_path:
        sources.append(mapping_path)
    sources.extend(path.resolve(strict=True) for path in args.evidence)
    # Preserve traceability to raw commands/counters/captures, not only the summary CSV.
    sources.extend(path for path in sorted(csv_path.parent.rglob("*")) if path.is_file())
    hashes = {str(path): digest(path) for path in sources}
    versions = {name: importlib.metadata.version(name)
                for name in ("reportlab", "python-pptx", "matplotlib")}
    summary = summarize(mapping, records)
    built = datetime.now(timezone.utc).isoformat()
    out.mkdir(parents=True, exist_ok=True)
    tables = write_tables(out, mapping, summary)
    architecture_image = architecture(out)
    images = make_plots(out, mapping, records)
    outcome_images = make_outcome_plots(out, mapping, records)
    notes = (ROOT / "docs/REPORT-NOTES.md").read_text()
    outcomes, protocols = numeric_findings(summary)
    findings = "## Measured findings\n\n" + "\n\n".join(outcomes + protocols)
    notes = notes.replace("\n## Scope and attribution", "\n\n" + findings + "\n\n## Scope and attribution", 1)
    notes = notes.replace("\n## Experimental methods",
                          "\n\n![Source-defined routed lab](architecture.png)\n\n## Experimental methods", 1)
    report = (
        notes + f"\n\n## Build and dataset provenance\n\nBuilt at {built} (UTC). "
        f"Dataset: `{csv_path.name}`; SHA-256 `{digest(csv_path)}`; {len(records)} rows. "
        "Full input paths and hashes are in build-manifest.json. Build time is not experiment time.\n\n"
        f"Evaluation started: {metadata['started_utc']}; finished: {completed['finished_utc']}. "
        f"Evaluator overall pass: {completed['passed']}. "
        f"Configuration: `{json.dumps(metadata['configuration'], sort_keys=True)}`.\n\n"
        "## Runtime verification and completion status\n\n" + runtime + "\n\n"
        + tables + "\n\n## Figures\n\n"
        + "Source-defined topology: [architecture.svg](architecture.svg).\n\n"
        + "\n\n".join(f"![{metric['label']}]({image.name})"
                      for metric, image in zip(mapping["metrics"], images))
        + "\n\n" + "\n\n".join(f"![{title}]({image.name})" for title, image in outcome_images)
    )
    (out / "final-report.md").write_text(report)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    render_report_pdf(out / "final-report.pdf", report,
                      [architecture_image] + images + [image for _, image in outcome_images])
    make_slides(out, summary, mapping, images, outcome_images, architecture_image)
    # Detect concurrent source/evidence mutation rather than silently claiming old hashes.
    if any(digest(Path(path)) != value for path, value in hashes.items()):
        raise RuntimeError("An input changed during generation; discard this build and rerun")
    manifest = {
        "built_at_utc": built, "environment": "Docker adaptation; VM unverified",
        "input_sha256": hashes, "dependencies": versions, "mapping": mapping,
        "outputs_sha256": {path.name: digest(path) for path in sorted(out.iterdir()) if path.is_file()},
    }
    (out / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Built local deliverables at {out}; visual review is still required.")


if __name__ == "__main__":
    main()
