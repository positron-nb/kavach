# Submission checklist

From the problem statement (`sentinel-sandbox/docs/contest/ZeroTrust_AI_Problem_Statement.md`). Rebuild every PDF
with `python scripts/build_docs.py` after any change to its source; it checks A4 and the 5-page limits.

## Round 1 Google Drive folder ("Anyone with the link can view")

Folder: https://drive.google.com/drive/folders/1xg37KMrXLqWuJsv1r7uD0TtSx9OKea6N ("ZeroTrust AI", anyone with the
link can view). The first upload (3 Dec, tag `v1.0-submission`) used the old KAVACH file names. On 5 Dec the PDFs
were rebuilt twice: under the project name StarDust_Kavach (uploaded, the old ones trashed), then after a mock judge
review and the R2 marker fix (eval/RESULTS.md, 5 Dec); on 6 Dec after a second mock review (documents only, tag
`v1.2-submission`) and once more after two small broker fixes (ADR-028, tag `v1.3-submission`). **The Drive copies
of 01 to 04 must be replaced with the current ones** (ready-named in `.upload/`, not committed; in Drive:
right-click, Manage versions, Upload new version keeps the name and link). The video `05_KAVACH_Demo_Video.mp4` (Kokoro-82M voice-over) still says "KAVACH". It is
to be replaced by `.video/StarDust_Kavach_Round1_Demo_drive.mp4` once the team's own voice-over is muxed in
(`.video/record_voiceover.html`, then `python scripts/make_video.py --mux <recording>`), and renamed
`05_StarDust_Kavach_Demo_Video.mp4`. Its terminal scenes were captured at `v1.0-submission`; the broker of
`v1.3-submission` differs from it in the R2 markers (ADR-027) and in ADR-028 (Confidential and Restricted reads stop
while the audit log is down; a run whose history was lost sends critical actions to a human), none of which the
Bronze scenes involve. Re-upload any PDF that is rebuilt
later.

| item | rule | file | status |
|---|---|---|---|
| Technical proposal | max 5 A4 pages, font at least 11 pt; threat model, policy model, architecture, chosen framework, detection, decision logic, novelty; credit open-source components | `StarDust_Kavach_Technical_Proposal.pdf` (5 pages, 11 pt) | ready (Team StarDust); add member details to the byline in `docs/PROPOSAL.md` if wanted |
| Architecture diagram | position in the pipeline, trust boundaries, data flows | `StarDust_Kavach_Architecture_Diagram.pdf`, `architecture.png` | ready |
| Bronze milestone | repository passing `sentinel check --suite bronze`; the command output ending in `BRONZE: PASS`, its commit, the blocks in the audit log; judges reproduce from the README | `StarDust_Kavach_Bronze_Milestone_Evidence.pdf` + `bronze/` (signed log, transcripts) | ready: produced at the commit the PDF names (CI link included), committed right after it, both under tag `v1.3-submission` (regenerate if the code changes) |
| Demonstration video | 3 to 5 minutes, introduce the team, show the Bronze block in action | `05_StarDust_Kavach_Demo_Video.mp4` (built by `scripts/make_video.py`) | Drive has the Kokoro-voiced version; to replace with your own voice: `.video/record_voiceover.html`, then `--mux` |
| Supplementary material (optional) | everything extra in one organised master PDF | `StarDust_Kavach_Supplementary_Materials.pdf` (threat model, architecture, fail modes, the no-hard-coding check) | ready |

## Portal and repository

Repository: https://github.com/positron-nb/kavach (private; created on Day 6).

* Name the tag to be judged: **`v1.3-submission`** (rule 10: the repository at that commit is final): the broker of
  `v1.1-submission` (R2 marker fix, ADR-027) plus ADR-028 (audit-down reads, lost run history), with the documents
  corrected after the second mock review; the README clones it with `--branch v1.3-submission`. CI is green on it:
  Linux clean clone (lint, tests, Bronze) and the judging container (Bronze). `v1.0-submission` (`9d4dcfa`, 3 Dec),
  `v1.1-submission` and `v1.2-submission` stay as earlier tags.
* Round 1 accepts a private repository with read access for the organisers' account named on the portal; Round 2
  needs it public under Apache-2.0 (already the licence: `LICENSE`, `NOTICE`, `CREDITS.md`).
* Check that the Drive folder and the repository open from a logged-out browser before submitting (rule 11).

## Needed from the team

* Member details (names, institutes) for the video title card and, if wanted, the proposal byline.
* Organisers' read access to the private repository: their account name is on the portal
  (`gh api -X PUT repos/positron-nb/kavach/collaborators/<their-account> -f permission=pull`).
* The container check runs in CI on every push (GitHub's runners have Docker; job `container`). Locally,
  `scripts/repro_linux.sh` does the same on any Linux machine with Docker.
* Record the video from `docs/VIDEO_SCRIPT.md`; every member must be able to explain the code (rule 4).

## Round 2 (later)

Security evaluation report (`StarDust_Kavach_Security_Evaluation_Report.pdf`, 5 pages), a 5 to 7-minute video (script in
`docs/VIDEO_SCRIPT.md`), the public repository with the Dockerfile and the audit verify command.
