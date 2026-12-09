# Local verification receipt

## Active workspace and preserved input

- Active source and Compose working directory:
  `/Users/warrenchristian/Developer/securenet-2026-12-08/project`.
- Original source snapshot: sibling `local-snapshot/`; original upstream clone:
  sibling `upstream/`. The supplied Documents source matched main before changes.
- Starting source hashes: `docs/snapshot-manifest.json`.
- No GitHub mutations were performed.

## Completed checks

| Check | Result | Evidence |
|---|---|---|
| Original unit suite | 13 passed | Original baseline execution |
| Final unit suite | 41 passed | `artifacts/unit-tests.txt` |
| Compose configuration and six services | Passed | `artifacts/final-state/` |
| Native ARM64 real HTTP/3 smoke | Passed, no skips | `artifacts/http3-smoke.txt` |
| Repeated evaluation | 222 policy matches: 150 allowed successes, 72 expected nonresponses | `artifacts/evaluation-20261209T035554.918356Z-cda4f85d/` |
| Corrected-classifier offline replay | 222/222 validated; 248 raw files hashed | Dataset `validation.json` |
| Packet/counter-backed live demo | 18/18 passed | `artifacts/demo-20261209T040540367414Z/` |
| Normal demo entry point, final rerun | 18/18 passed | `artifacts/demo-20261209T041113363565Z/`; `artifacts/final-demo-console.txt` |
| Guest ICMP isolation | 12/12 passed | `artifacts/isolation-20261209T040642239119Z/` |
| Final router state | Segmented, default DROP, guest deny, no default route | `artifacts/final-state/router-rules.txt`, `router-routes.txt` |
| Source whitespace checks | Passed | `artifacts/final-state/diff-check.txt` |

Independent review reclassified the complete dataset, recalculated summary
statistics and units, verified all 18 captured demo flows and 12 ICMP records,
and found no blocking defects in the documented Docker conclusions.
The router policy script is unchanged against main. The bridge-isolation
tradeoff is disclosed in the report.

## Report and evidence file opening

The final 17-page report and the 23-slide automatically generated reference
presentation were parsed and every PDF page rendered. All report pages and
reference presentation slides were visually inspected via contact sheets.
The first report rendering was retained separately; the final rendering fixes
numeric table wrapping and removes confusing negative loss-axis labels.

`artifacts/visual-review/verification.json` records successful PDF/PPTX, SVG,
PNG, CSV and JSON parsing, no PDF text outside page bounds, no missing PPTX
relationship targets, and no shapes outside the reference slide bounds.
The reference PPTX also opened in Keynote. The original failure capture
opened in Wireshark with its two SYN frames visible.

The actual measured-results page was rendered and its screenshot inspected:
`artifacts/screenshots/screenshot_127_0_0_1_2026-12-09T04-10-40-473Z_frame1.png`.
The temporary screenshot HTTP server stopped afterward.

The team's subsequently supplied `455 Template.pptx` is the presentation
source of record. Its original is preserved under `artifacts/existing-slides/`;
its update and native-preview checks are recorded there separately.
The automatically generated presentation remains a reference draft.

The final supplied-template deck contains 14 slides. Its final saved revision
has SHA-256 `9daa8a39d846900b2a34f3402cffbf0c322a27568b202a16f8980ddc7f57379c`.
A newer Downloads save appeared during verification; it was preserved and
adopted rather than overwritten. Independent comparison confirmed unchanged
slide order, all 14 speaker-note texts, measurements and evidence references;
the closing subtitle was removed. The project copy matches that revision.
The original eight-slide file is also backed up in Downloads as
`455 Template.before-SecureNet-update.pptx`.

The deck opened in Keynote without the original missing-font warning. All
14 slides were rendered through native QuickLook conversion and Chromium
printing, and all final contact sheets were visually inspected. The companion
`455 Template.pdf` is a browser print of that native preview, not a PowerPoint
PDF export. Final PDF text bounds contain no out-of-page spans; PPTX package
CRC, relationships and shape bounds pass. See
`artifacts/existing-slides/installed-file.json`, `concurrent-preview.json`,
`final-file-checks.txt` and `artifacts/visual-review/455 Template-contact-*.png`.

## Submission decisions still outstanding

No course grading rubric or instructor approval for replacing the proposed
VirtualBox/OPNsense/tagged-VLAN environment was supplied. Four VM disks are
missing; the VM guest addressing and firewall policy differ from the Docker
experiment. These remain submission blockers unless the instructor accepts
the clearly labeled Docker adaptation. No VM performance/security results
are claimed. QUIC wire loss, injected-loss behavior, WAN performance and
statistically isolated firewall overhead remain unmeasured.
