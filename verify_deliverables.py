"""Read-only deliverable checks; writes only artifacts/visual-review."""
from pathlib import Path
import csv
import hashlib
import importlib.metadata
import io
import json
import posixpath
import xml.etree.ElementTree as ET
import zipfile
import pymupdf

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "deliverables"
OUT = ROOT / "artifacts" / "visual-review"
OUT.mkdir(parents=True, exist_ok=True)
before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
          for p in SOURCE.iterdir() if p.is_file()}
result = {"pdf": {}, "pptx": {}, "svg": {}, "png": {}, "csv": {}, "json": {}}
for path in sorted(SOURCE.glob("*.pdf")):
    doc = pymupdf.open(path)
    entries = []
    images = []
    text_pages = []
    for number, page in enumerate(doc, 1):
        outside = []
        near_edge = []
        spans = []
        data = page.get_text("dict", clip=pymupdf.Rect(-10000, -10000, 10000, 10000))
        for block in data["blocks"]:
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    if not span["text"].strip():
                        continue
                    spans.append(span)
                    x0, y0, x1, y1 = span["bbox"]
                    item = {"text": span["text"], "bbox": span["bbox"]}
                    if x0 < -0.5 or y0 < -0.5 or x1 > page.rect.width + .5 or y1 > page.rect.height + .5:
                        outside.append(item)
                    elif min(x0, y0, page.rect.width-x1, page.rect.height-y1) < 5:
                        near_edge.append(item)
        png = OUT / f"{path.stem}-page-{number:02}.png"
        page.get_pixmap(dpi=150).save(png)
        images.append(png)
        text_pages.append(f"PAGE {number}\n" + page.get_text())
        entries.append({"page": number, "width": page.rect.width, "height": page.rect.height,
                        "text_spans": len(spans), "outside_page": outside, "within_5pt_edge": near_edge,
                        "render": str(png)})
    (OUT / f"{path.stem}-extracted.txt").write_text("\n\n".join(text_pages))
    per_sheet = 4 if path.stem == "final-report" else 6
    rows = per_sheet // 2
    cell_w, cell_h = (650, 880) if per_sheet == 4 else (1000, 590)
    sheets = []
    for start in range(0, len(images), per_sheet):
        sheetdoc = pymupdf.open()
        sheet = sheetdoc.new_page(width=cell_w*2, height=cell_h*rows)
        for index, image in enumerate(images[start:start+per_sheet]):
            x, y = (index % 2)*cell_w, (index // 2)*cell_h
            sheet.insert_image(pymupdf.Rect(x+8, y+8, x+cell_w-8, y+cell_h-8), filename=str(image))
        target = OUT / f"{path.stem}-contact-{start//per_sheet+1:02}.png"
        sheet.get_pixmap(dpi=100).save(target)
        sheets.append(str(target))
        sheetdoc.close()
    result["pdf"][path.name] = {"pages": len(doc), "repaired": doc.is_repaired,
                                 "checks": entries, "contact_sheets": sheets}
    doc.close()

NS = {"p": "http://schemas.openxmlformats.org/presentationml/2006/main",
      "a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
for path in sorted(SOURCE.glob("*.pptx")):
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        names = set(z.namelist())
        xml = {name: ET.fromstring(z.read(name)) for name in names
               if name.endswith((".xml", ".rels"))}
        presentation = xml["ppt/presentation.xml"]
        size = presentation.find("p:sldSz", NS)
        width, height = int(size.get("cx")), int(size.get("cy"))
        slides = sorted((n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml")),
                        key=lambda n: int(n.split("slide")[-1].split(".")[0]))
        missing = []
        for name, root in xml.items():
            if not name.endswith(".rels"):
                continue
            base = posixpath.dirname(posixpath.dirname(name))
            for rel in root:
                if rel.get("TargetMode") == "External":
                    continue
                target = rel.get("Target", "")
                resolved = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join(base, target))
                if resolved not in names:
                    missing.append({"relationship": name, "target": resolved})
        checks = []
        for name in slides:
            shapes = []
            for shape in xml[name].findall(".//p:sp", NS) + xml[name].findall(".//p:pic", NS):
                text = " ".join(e.text or "" for e in shape.findall(".//a:t", NS))
                transform = shape.find(".//a:xfrm", NS)
                if transform is None:
                    continue
                off, ext = transform.find("a:off", NS), transform.find("a:ext", NS)
                if off is None or ext is None:
                    continue
                x, y, w, h = int(off.get("x")), int(off.get("y")), int(ext.get("cx")), int(ext.get("cy"))
                shapes.append({"text": text, "bounds_emu": [x, y, w, h],
                               "outside_slide": x < 0 or y < 0 or x+w > width or y+h > height})
            checks.append({"slide": name, "shapes": shapes,
                           "text": " ".join(e.text or "" for e in xml[name].findall(".//a:t", NS))})
        result["pptx"][path.name] = {"slides": len(slides), "slide_size_emu": [width, height],
                                    "zip_crc_error": bad, "xml_parts_parsed": len(xml),
                                    "missing_relationship_targets": missing, "checks": checks,
                                    "limitation": "Structural checks only; no native PPTX rendering or font-layout validation."}
for path in sorted(SOURCE.iterdir()):
    if path.suffix == ".svg":
        root = ET.fromstring(path.read_bytes())
        result["svg"][path.name] = {"root": root.tag, "width": root.get("width"),
                                    "height": root.get("height"), "viewBox": root.get("viewBox")}
    elif path.suffix == ".png":
        pix = pymupdf.Pixmap(str(path))
        result["png"][path.name] = {"width": pix.width, "height": pix.height, "channels": pix.n}
    elif path.suffix == ".csv":
        rows = list(csv.reader(io.StringIO(path.read_text())))
        result["csv"][path.name] = {"rows": len(rows)-1, "columns": rows[0],
                                    "inconsistent_rows": [i for i, row in enumerate(rows, 1) if len(row) != len(rows[0])]}
    elif path.suffix == ".json":
        value = json.loads(path.read_text())
        result["json"][path.name] = {"type": type(value).__name__,
                                     "keys": list(value) if isinstance(value, dict) else None}
after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
         for p in SOURCE.iterdir() if p.is_file()}
result["inputs_unchanged"] = before == after
result["input_sha256"] = before
(OUT / "verifier-dependencies.txt").write_text("Verification-only dependency (not part of deliverable build):\nPyMuPDF=="
                                              + importlib.metadata.version("PyMuPDF") + "\n")
(OUT / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps({"counts": {k: len(v) for k, v in result.items() if isinstance(v, dict) and k != "input_sha256"},
                  "pdf": {name: {"pages": info["pages"], "contact_sheets": info["contact_sheets"],
                                 "outside_page_spans": sum(len(p["outside_page"]) for p in info["checks"])}
                          for name, info in result["pdf"].items()},
                  "pptx": {name: {"slides": info["slides"], "missing_relationship_targets": info["missing_relationship_targets"],
                                  "outside_slide_shapes": sum(s["outside_slide"] for p in info["checks"] for s in p["shapes"])}
                           for name, info in result["pptx"].items()},
                  "inputs_unchanged": result["inputs_unchanged"]}, indent=2))
