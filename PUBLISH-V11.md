# AegisOps publish round — v10 video + v11 repo/Devpost (ashly approved 22:36 EET Dec 7)

Status at handoff (Dec 7 ~23:15 EET): local prep DONE; git push BLOCKED
pending go-ahead (fetched remote content tripped an execution-risk check;
repo is ashly's own 2t2ot/aegisops — merge/push needs explicit OK).
YouTube + Devpost need the live Mac browser (signed in: GitHub 2t2ot,
Devpost sssmus6, YouTube @Ashly2003eg).

## Verified local state
- `demo-video-v10.mp4`: 1920×1080 h264 + AAC, 172.7s, 6,613,386 B,
  sha256 `faf9122464347869a3b81b39c725aec5e3cffbc7a702ddc5232544daa7794412`
  (matches V10-REPORT.md). Motion-free, no burned captions (approved as-is).
- `aegisops-captions-v10.srt` (2.6K) — upload as YouTube English track.
- `thumbnail-v10.png` (62K).
- Local git: HEAD `8bb6c7f` (v11 commit, unpushed). origin/main
  `8ac855d` ("Update demo video to v8.2") — diverged: local 2 ahead /
  remote 19 ahead (remote carries v9 publish + `docs/` Pages source).
  Working tree also has uncommitted v10-era files (server.py, demo
  target, static-demo/index.html, DEMO-SCRIPT.md, many untracked
  v9/v10/v11 artifacts) — the publish commit must include them
  (exclude `__pycache__`, `.video-work-*`, `aegisops-data/` runtime data).
- `demo-data.json` at repo root == `static-demo-v11/demo-data.json`
  (sha256 `9311989c…`), 67 findings — raw URL
  `https://raw.githubusercontent.com/2t2ot/aegisops/main/demo-data.json`
  resolves once pushed.
- README updated locally (v11 heading + 50 checks + OWASP-v11 link);
  numbers: 1,138 tests, 50 checks, 67 findings 9C/29H/20M/9L, weak-apps
  recall 85.5% / precision 99.6%, real-50 precision 98.23%.
- Pages currently live at https://2t2ot.github.io/aegisops/ (v9 build,
  verified loading Dec 7 21:08 UTC crawl).
- Devpost texts ready: `submissions/SLAY-v11.md`,
  `submissions/ZYRELYX-v11.md` (swap `VIDEO_URL` after upload).

## Step 1 — GitHub push (needs go-ahead, then run in repo)
1. `git fetch origin` (done). Merge `origin/main` into local `main`.
   Conflict policy: local v11 wins for code/reports/README; preserve
   remote-only files (v9 reports, screenshots-v8, captions-v8).
2. Pages: replace `docs/index.html` with `static-demo-v11/index.html`
   content; copy root `demo-data.json` to `docs/demo-data.json` (fallback
   leg) and `static-demo-v11/artifacts/` → `docs/artifacts/` if the v11
   index references them (check relative paths in the file first).
3. Stage the publish set: all modified tracked files + untracked
   v9/v10/v11 sources, reports, eval, screenshots-v10, submissions,
   captions-v10, thumbnail-v10, PUBLISH-V11.md. Exclude: `__pycache__`,
   `.video-work-*`, `aegisops-data/`, `preview/`, demo-video-*.mp4
   (videos live on YouTube, not in git — matches prior publishes).
   Add a `.gitignore` for the excludes if absent.
4. Commit: `AegisOps v11 publish: live-fetch demo, 50 checks, 1138 tests, v11 benchmark + Devpost texts`
5. `git push origin main`. Verify: repo README renders v11 numbers;
   `https://raw.githubusercontent.com/2t2ot/aegisops/main/demo-data.json`
   returns 200; Pages https://2t2ot.github.io/aegisops/ shows v11 demo
   and the `#dataSource` badge reads LIVE with a timestamp (open in Mac
   Chrome; sandbox proxy cannot reach raw.githubusercontent.com).

## Step 2 — YouTube (Mac browser, @Ashly2003eg)
1. Upload `demo-video-v10.mp4`. Title:
   `AegisOps — Autonomous Security-Posture Agent (Hackathon Demo)`
   Description:
   ```
   AegisOps probes a live web deployment, chains findings into attack
   paths, generates remediation (SARIF, patches, hardened configs, a
   full PR loop), then re-probes the fixed deployment to verify closure
   — and mutation-tests its own fixes.

   Recorded run: posture 13/100 → 100/100 · 67 findings (9 critical) ·
   24 attack paths · 60 verified closures · 74/74 fix-survival
   mutations · 1,138 automated tests · published benchmark (85.5%
   weak-apps recall, 99.6% precision; 98.23% precision across 50 real
   sites, passive).

   Live demo (Judge Mode): https://2t2ot.github.io/aegisops/
   Repository: https://github.com/2t2ot/aegisops

   Built for SLAY HACKS and Zyrelyx Global AI. Demo targets are local
   loopback twins; real-site measurement was passive-only.
   ```
   Visibility: Public (ashly approved publish; prior rounds used
   Unlisted-then-public — follow the channel's current setting, but the
   Devpost embed must play for judges). Not made for kids. Language:
   English. Thumbnail: `thumbnail-v10.png`.
2. Wait for HD processing; verify playback with sound, no burned-in
   captions visible.
3. Studio → Subtitles → English → Upload file → With timing →
   `aegisops-captions-v10.srt` → Publish. Verify CC renders SRT text.
4. Record the public URL. Do NOT delete v8.2 (`NoxQC4DHXqg`) yet.

## Step 3 — Devpost (Mac browser, sssmus6)
Projects: SLAY `aegisops-autonomous-security-posture-agent`;
Zyrelyx `aegisops-autonomous-security-posture-agent-nb20z6`.
For each:
1. Replace story text with `submissions/SLAY-v11.md` /
   `ZYRELYX-v11.md`, swapping `VIDEO_URL` for the Step-2 URL.
2. Set Video demo URL to the new YouTube URL; save; verify embed plays.
3. Attachments: updated `SLAY-v11.md` / `ZYRELYX-v11.md`.
4. Gallery: `screenshots-v10/01..10` (10 shots incl. attack-paths,
   estate/SaaS, benchmark-eval).
5. Verify header still SUBMITTED, 5/5 steps. Record both project URLs.

## Step 4 — Cleanup (only after both embeds verified playing v10)
1. YouTube Studio: permanently delete v8.2 (`NoxQC4DHXqg`) and any
   other superseded AegisOps uploads; keep only the v10 video. Verify
   Content list.
2. Local: delete `demo-video-v6/v7/v8/v81/v82/v9.mp4`, old caption
   files except v10, `preview/preview-v7/v8/v81/v82/v9.mp4`,
   `v7-backup/`, `push-v9/` once v11 is live everywhere. Keep v10/v11.
3. Append receipts (YouTube URL, Devpost URLs, push commit, deletions)
   to `~/memory/2026-12-07.md`.

## Receipts to report back
YouTube v10 URL (+ CC verified) · push commit hash · Pages LIVE-badge
verification · both Devpost URLs · list of deleted videos/files.
