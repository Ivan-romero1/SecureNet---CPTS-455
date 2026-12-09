"""Create a local handoff archive with source, deliverables, raw evidence and hashes."""
import hashlib
import json
from pathlib import Path
import zipfile


def main():
    root = Path(__file__).resolve().parent
    excluded = {".git", ".venv-deliverables", "__pycache__", "deliverables-first-render",
                "visual-review-first-render"}
    files = [p for p in sorted(root.rglob("*")) if p.is_file()
             and not any(part in excluded for part in p.relative_to(root).parts)
             and p.name not in {".DS_Store", "handoff-manifest.json"}]
    manifest = {
        "scope": "Local Docker adaptation; VM/instructor decisions remain outstanding.",
        "presentation": "deliverables/455 Template.pptx",
        "report": "deliverables/final-report.pdf",
        "files": {str(p.relative_to(root)): {
            "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()
        } for p in files},
    }
    receipt = root / "artifacts/handoff-manifest.json"
    receipt.write_text(json.dumps(manifest, indent=2) + "\n")
    destination = root.parent / "SecureNet-local-handoff.zip"
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in [*files, receipt]:
            archive.write(path, "SecureNet-CPTS455/" + str(path.relative_to(root)))
    with zipfile.ZipFile(destination) as archive:
        if archive.testzip() is not None:
            raise RuntimeError("Archive CRC verification failed")
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    destination.with_suffix(".zip.sha256").write_text(f"{digest}  {destination.name}\n")
    print(f"{destination}\n{destination.stat().st_size} bytes\nSHA256 {digest}")


if __name__ == "__main__":
    main()
