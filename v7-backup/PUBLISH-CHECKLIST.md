# AegisOps publish checklist — run when ashly's Mac is open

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
