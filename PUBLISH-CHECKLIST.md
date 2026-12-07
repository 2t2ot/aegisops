# AegisOps publish checklist — run when ashly's Mac is open

## v8 addendum (Dec 7 strengthening pass — publish v8, not v7)

v8 supersedes v7 (v7 files kept intact as fallback in `v7-backup/`).
**Media gate:** show ashly `preview/preview-v8.mp4` (25s, v8-detectors
segment with audio) and get his approval before replacing the live v6 video
anywhere. Full video: `demo-video-v8.mp4`; captions: `aegisops-captions-v8.srt`
(upload as YouTube subtitle track; no burned-in captions).

v8 numbers that must match everywhere: posture **13/100** weak / **100/100**
fixed · **33 findings (6 critical, 8 high, 11 medium, 7 low, 1 info)** ·
**22 artifacts (14 issue drafts)** · verify **32 resolved / 1 still open
(OSV lookup unavailable) / 0 newly introduced** · **14 tests green**.
Honest note for judges: OSV was unreachable from the build environment; the
agent reports that as an info finding instead of inventing dependency
results. If OSV is reachable at publish time, re-run `python3 demo/run_demo.py`
+ `python3 build_screenshots_v8.py` + `python3 build_video_v8.py` and update
numbers before uploading.

v8 publish deltas vs the v7 steps below:
- GitHub: upload the same paths as §1, plus `tests/test_v8_detectors.py`,
  `aegisops-report-v8.json/.md/.html` (in place of the v7 report names),
  `screenshots-v8/01..08` (08-v8-detectors is new), `build_screenshots_v8.py`,
  `build_video_v8.py`, `aegisops-captions-v8.srt`. Commit message:
  `AegisOps v8: 7 new detectors (SSRF/IDOR/cache/state/race/SSTI/sibling), 33 findings, 14 tests`.
- YouTube: upload `demo-video-v8.mp4` (same title/description as §2),
  Unlisted; upload `aegisops-captions-v8.srt`; verify CC + no burned captions.
- Devpost (SLAY + Zyrelyx): swap VIDEO line + Video demo URL to v8; gallery
  uses `screenshots-v8/01..08`; story numbers = v8 numbers above.
- Cleanup: delete v6 (`9yM5YuBR6lo`) only after both Devpost embeds play v8;
  local delete `demo-video-v6.mp4`, `demo-video-v7.mp4` +
  `aegisops-captions.srt`, `aegisops-captions-v7.srt`, `preview/preview-v7-35-60.mp4`
  after v8 is live; keep v8 files. (`v7-backup/` code snapshot may be deleted
  once v8 is live.)

---

Prepared Dec 7 while ashly slept. Nothing below has been uploaded yet.
**Media gate:** show ashly `preview/preview-v7-35-60.mp4` (and the full
`demo-video-v7.mp4` on request) and get his approval before replacing the
live v6 video anywhere.

## 0. Preconditions
- [ ] ashly approved the v7 preview (audio + visuals).
- [ ] Mac Chrome signed in: GitHub (2t2ot), Devpost (sssmus6), YouTube (@Ashly2003eg).

## 1. GitHub — upload changed files to https://github.com/2t2ot/aegisops
Upload/replace these paths (preserve folders), commit message:
`AegisOps v2: 13 probes, verify loop, reports, tests, CI gate`

- [ ] `README.md`
- [ ] `DEMO-SCRIPT.md`
- [ ] `aegisops/agent.py`
- [ ] `aegisops/tools.py`
- [ ] `aegisops/report.py` (new)
- [ ] `demo/target_server.py`
- [ ] `demo/fixed_target_server.py` (new)
- [ ] `demo/run_demo.py` (new)
- [ ] `demo/package.json` (new)
- [ ] `demo/targets.txt` (new)
- [ ] `tests/test_agent.py` (new)
- [ ] `aegisops-report.json`
- [ ] `aegisops-report.md` (new)
- [ ] `aegisops-report.html` (new)
- [ ] `static-demo/index.html`
- [ ] `docs/index.html` — replace with the new `static-demo/index.html` content
      (Pages source is `main:/docs`)
- [ ] `screenshots/01-dashboard.png` … `06-verify-loop.png` (refreshed)
- [ ] `screenshots/07-architecture.png` (new)
- [ ] `build_screenshots.py`, `build_video_v7.py` (build reproducibility)
- [ ] `aegisops-captions-v7.srt`
- [ ] Verify: repo README renders 13/100 + 26 findings; Pages
      https://2t2ot.github.io/aegisops/ shows the new snapshot and the clone
      command `git clone https://github.com/2t2ot/aegisops.git`.

## 2. YouTube — publish v7 (only after preview approval)
- [ ] Upload `demo-video-v7.mp4`: title
      `AegisOps — Autonomous Security-Posture Agent (Hackathon Demo)`,
      same description as v6 (live demo + repository links), Unlisted,
      not made for kids, English.
- [ ] Wait for HD processing; verify it plays with sound and shows no
      burned-in captions.
- [ ] Studio → Subtitles → English → Upload file → With timing →
      `aegisops-captions-v7.srt` → Publish. Verify CC renders the SRT text.
- [ ] Record the v7 URL. Do **not** delete v6 yet.

## 3. Devpost — SLAY + Zyrelyx
For both projects (SLAY: aegisops-autonomous-security-posture-agent;
Zyrelyx: aegisops-autonomous-security-posture-agent-nb20z6):
- [ ] Replace story text with the updated submission file
      (`~/workspace/hackathons/submissions/SLAY.md` /
      `ZYRELYX.md`), swapping the marked VIDEO line for the v7 URL.
- [ ] Set Video demo URL to v7; save; verify the embed plays v7.
- [ ] Replace attachments: `SLAY.md` / `ZYRELYX.md` (updated files).
- [ ] Gallery: replace screenshots with refreshed 01–06 and add
      `07-architecture.png`.
- [ ] Verify header still shows SUBMITTED, 5/5 steps.

## 4. Cleanup after embeds verified
- [ ] YouTube Studio: permanently delete v6 (`9yM5YuBR6lo`) only after both
      Devpost embeds play v7. Verify Content list shows only v7.
- [ ] Local: delete `demo-video-v6.mp4` and `aegisops-captions.srt` (v6 SRT);
      keep `demo-video-v7.mp4` + `aegisops-captions-v7.srt`.
- [ ] Update `~/memory/2026-12-07.md` with the v7 URL and verification receipts.

## Numbers that must match everywhere
Posture 13/100 · 26 findings (4 critical, 7 high, 8 medium, 7 low) ·
19 artifacts (11 issue drafts) · verify 21 resolved / 5 still open /
0 newly introduced · fixed web target 100/100.
