"""Create a browser-readable copy of macOS's native QuickLook PPTX preview.

Usage: .venv-deliverables/bin/python preview_template.py 'deliverables/455 Template.pptx'
Outputs only under artifacts/existing-slides; never changes the input deck.
"""
import argparse
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import quote, unquote

import pymupdf


def remove_verified_phantom(markup, source):
    """Remove only a proven QuickLook duplicate in this exact reviewed deck.

    The PPTX contains its lime roundRect on the cover only. QuickLook repeats
    that cover's Attachment1 at identical coordinates on slides 10–13 despite
    those slide parts having no image relationships, lime colors or roundRects.
    Preserve both native HTML files; apply this solely to browser derivatives.
    Fail closed on an unexpected HTML structure for the reviewed source hash.
    """
    verified_sha = "13e60b54931a59e1424c7d7f7509b1c654c8d819092eddfdcfd68feb575885a4"
    if hashlib.sha256(source.read_bytes()).hexdigest() != verified_sha:
        return markup, []
    chunks = re.split(r'(<div\b[^>]*\bclass=["\']slide["\'][^>]*>)', markup)
    if (len(chunks) - 1) // 2 != 14:
        raise ValueError("Verified artifact correction requires exactly 14 slide containers")
    expected = {1, 10, 11, 12, 13}
    removed = []
    for number in range(1, 15):
        index = number * 2
        pattern = (r'<img src="Attachment1\.(?:pdf|browser\.png)" '
                   r'style="position:absolute; top:197; left:752; width:111; height:111;">')
        matches = re.findall(pattern, chunks[index])
        if len(matches) != (1 if number in expected else 0):
            raise ValueError(f"Unexpected Attachment1 count/position on slide {number}; refusing correction")
        if number in expected - {1}:
            chunks[index] = re.sub(pattern, "", chunks[index])
            removed.append({
                "slide": number, "removed_tag": matches[0],
                "reason": "QuickLook-only duplicate of cover outline; absent from source PPTX",
            })
    return "".join(chunks), removed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pptx", type=Path)
    args = parser.parse_args()
    source = args.pptx.expanduser().resolve(strict=True)
    if source.suffix.lower() != ".pptx" or not source.is_file():
        parser.error("Input must be an existing .pptx file")
    root = Path(__file__).resolve().parent
    destination = root / "artifacts" / "existing-slides"
    destination.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="native-preview-", dir=destination))
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    try:
        process = subprocess.run(
            ["/usr/bin/qlmanage", "-p", "-o", str(output), str(source)],
            capture_output=True, text=True, timeout=120, check=False,
        )
    except subprocess.TimeoutExpired as error:
        (output / "failure.txt").write_text(str(error))
        raise SystemExit(f"QuickLook timed out; diagnostic directory: {output}") from error
    (output / "qlmanage.log").write_text(process.stdout + "\n" + process.stderr)
    previews = list(output.glob("*.qlpreview/Preview.html"))
    if process.returncode or len(previews) != 1:
        raise SystemExit(f"QuickLook failed or returned unexpected previews; see {output}/qlmanage.log")
    native = previews[0]
    original = native.read_bytes()
    # Both the original filename and an explicitly named archival copy remain byte-identical.
    preserved = native.with_name("Preview.native.html")
    preserved.write_bytes(original)
    markup = original.decode("utf-8")
    markup, phantom_corrections = remove_verified_phantom(markup, source)
    attachments = {}

    def replace_image(match):
        prefix, quote, reference = match.group(1, 2, 3)
        if not unquote(reference).lower().endswith(".pdf"):
            return match.group(0)
        attachment = (native.parent / unquote(reference)).resolve()
        if not attachment.is_relative_to(native.parent.resolve()) or not attachment.is_file():
            raise ValueError(f"Nonlocal or missing PDF attachment: {reference}")
        if reference not in attachments:
            with pymupdf.open(attachment) as document:
                if len(document) != 1:
                    raise ValueError(f"Expected one-page image attachment: {attachment}")
                target = attachment.with_name(attachment.stem + ".browser.png")
                pixmap = document[0].get_pixmap(dpi=216, alpha=True)
                pixmap.save(target)
            attachments[reference] = {
                "png": target.name, "width": pixmap.width, "height": pixmap.height,
                "alpha": bool(pixmap.alpha),
            }
        return prefix + quote + html.escape(attachments[reference]["png"], quote=True) + quote

    markup = re.sub(r'(<img\b[^>]*?\bsrc\s*=\s*)(["\'])(.*?)\2',
                    replace_image, markup, flags=re.IGNORECASE)
    count = 0

    def identify_slide(match):
        nonlocal count
        count += 1
        return match.group(0)[:-1] + f' id="slide-{count:02d}" data-slide-number="{count}">'

    markup = re.sub(r'<div\b[^>]*\bclass=["\']slide["\'][^>]*>',
                    identify_slide, markup, flags=re.IGNORECASE)
    if not count:
        raise ValueError("QuickLook returned no div.slide elements")
    # Preserve native quirks-mode HTML and unitless styles; no layout reconstruction.
    browser = native.with_name("BrowserPreview.html")
    browser.write_text(markup, encoding="utf-8")
    if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
        raise RuntimeError("Source deck changed during preview generation")
    relative = browser.relative_to(root).as_posix()
    report = {
        "source": str(source), "source_sha256": digest,
        "native_preview": str(native), "native_archive": str(preserved),
        "native_html_sha256": hashlib.sha256(original).hexdigest(),
        "browser_preview": str(browser), "slides": count,
        "pdf_image_conversions": attachments,
        "verified_preview_only_corrections": phantom_corrections,
        "selectors": [f"#slide-{i:02d}" for i in range(1, count + 1)],
        "serve_command": f"python3 -m http.server 8765 --bind 127.0.0.1 --directory '{root}'",
        "url": "http://127.0.0.1:8765/" + quote(relative),
        "limitations": [
            "Native QuickLook conversion, not a PowerPoint/Keynote export.",
            "Browser fonts and QuickLook conversion may differ from the authored deck.",
            "No browser screenshot or print-to-PDF is performed by this helper.",
        ],
    }
    (output / "preview-manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
