"""Print a native QuickLook browser preview to a local companion PDF."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    preview = args.preview.resolve(strict=True)
    print_page = preview.with_name("PrintPreview.html")
    css = """<style>@page {size:960px 540px;margin:0}
@media print {html,body{margin:0!important;padding:0!important}
div.slide{margin:0!important;width:960px!important;height:540px!important;
break-after:page;break-inside:avoid;box-shadow:none!important}
div.slide:last-of-type{break-after:auto}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style>"""
    print_page.write_text(preview.read_text().replace("</head>", css + "</head>"))
    with tempfile.TemporaryDirectory(prefix="securenet-chrome-") as profile:
        command = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                   "--headless", f"--user-data-dir={profile}",
                   "--no-pdf-header-footer", "--timeout=10000",
                   f"--print-to-pdf={args.output.resolve()}", print_page.as_uri()]
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        preview.with_name("print.log").write_text(
            repr(command) + "\n" + result.stdout + result.stderr)
        result.check_returncode()
    if not args.output.is_file():
        raise RuntimeError("Chrome did not create the requested PDF")
    print(args.output.resolve())


if __name__ == "__main__":
    main()
