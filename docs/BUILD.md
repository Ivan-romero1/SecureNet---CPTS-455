# Build local deliverables

Run from the project root. Rendering runs locally and does not change lab policy.

```sh
python3 -m venv .venv-deliverables
.venv-deliverables/bin/python -m pip install -r requirements-deliverables.txt
.venv-deliverables/bin/python build_deliverables.py \
  --csv artifacts/<completed-evaluation>/results.csv \
  --runtime-update docs/<verified-runtime-update>.md \
  --out deliverables
```

Replace the bracketed paths with the actual completed evaluation and verified runtime update. Wait for the primary's final offline revalidation and synchronized demo evidence before building. Do not build from a still-running evaluator.

The project must include `docs/branch-assessment.md` and `docs/snapshot-manifest.json`. The CSV's directory must include `metadata.json` and the completed `results.json`. An optional `--mapping` JSON overrides the explicit built-in evaluator field mapping. Unknown outcome labels are rejected rather than silently classified; update the mapping if the hardened evaluator introduces an outcome.

`--out` defaults to `deliverables/` and must be a new or empty directory inside the project. For another build, use a different directory, such as `--out deliverables-reviewed`. Use repeated `--evidence <path>` flags to include additional diagnostic/demo files in the hash manifest. All files in the evaluation directory are hashed automatically.

Outputs include the PDF/Markdown report, PDF/PPTX slides, architecture SVG/PNG, metric/outcome SVG/PNG figures, CSV/JSON summaries, and `build-manifest.json`. Requirements pin the three direct rendering dependencies to the installed versions; the build manifest also records their versions.

Review the numerical findings against raw trials, confirm expected denies are not described as execution failures, and visually inspect every PDF and slide page before delivery. A successful build does not verify network behavior or replace the missing VM deployment.
# Team template presentation

Use `deliverables/455 Template.pptx` for the team's presentation. The matching
`455 Template.pdf` is a locally printed native QuickLook preview.
The same final PPTX is at `~/Downloads/455 Template.pptx`, with the original
eight-slide backup beside it as `455 Template.before-SecureNet-update.pptx`.

`edit_template.py` records how the original supplied template was expanded with
measured results. It reads the preserved template and metric CSVs, and writes
the project copy; it never writes Downloads. Running it again regenerates the
assistant-authored version and replaces the project copy, so preserve later
manual presentation edits first. The final saved revision, including the
subsequent closing-slide edit, is preserved byte-for-byte in
`artifacts/existing-slides/455 Template.concurrent-044333.pptx`.

For a preview of a chosen PPTX:

```sh
.venv-deliverables/bin/python preview_template.py 'deliverables/455 Template.pptx'
```

The printed result supplies a `browser_preview` path. To create its companion PDF:

```sh
.venv-deliverables/bin/python print_template_preview.py \
  'PATH-TO-BrowserPreview.html' 'deliverables/455 Template.pdf'
```

These optional preview commands require macOS QuickLook, Google Chrome and
PyMuPDF 1.28.2. They preserve the native preview and record conversion logs.
The deck itself remains editable in presentation software without these tools.
