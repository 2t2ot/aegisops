# AegisOps video v8.2 — fixed highlight frames (Dec 7, 2026)

Trigger: ashly Dec 7 12:38 EET — fix the current version's video frames
(v8.1's blue highlight boxes overlapped and covered text; his screenshot
showed the findings box edge cutting across table rows, hiding
"/server-status" row text).
Status: BUILT + VERIFIED. NOT uploaded — awaiting ashly's approval of
preview-v82 (media gate).

## Outputs

| File | Duration | Size | sha256 |
|---|---|---|---|
| `demo-video-v82.mp4` (1920×1080, 30fps, AAC 48kHz stereo) | 133.57s | 4,816,078 B | `f3dae932d11e866cea7b866ffcac6c59651ea48d8fffb865d2c673e30351f76e` |
| `preview/preview-v82.mp4` (1280×720 full-length preview) | 133.57s | 3,406,862 B (≤20MB ✓) | `bb4af2191c1f437f7e75311d2490d28ed15b4e1f71da6fd2b3fe69d93ac663da` |
| `aegisops-captions-v82.srt` | 10 cues | 1,903 B | `ae80cca58b3eed12a1a3f44f44df7aa4986a32dbafecf3e38bbfcbad23e147de` (identical to v81 — same timeline) |
| Builders | `build_video_v82.py`, `build_screenshots_v81.py` (new; v8/v81 scripts untouched) | | |
| Screenshots | `screenshots-v81/` (8 PNGs; `screenshots-v8/` untouched) | | |

## What was wrong in v8.1

1. **Findings box edge through text** — v8.1 box `[96,385,1824,650]` put its
   bottom edge at y=650, straight through the 5th table row (rows start
   y=452, step 50), and a second nested box `[96,385,1824,1010]` doubled
   the top border.
2. **v8-detectors edges through rows** — boxes ending/starting at y=650 cut
   detector row 4 (panel y=630–718).
3. **Architecture edges through arrows** — box edges at x=520/1400 crossed
   the "→" glyphs between panels.
4. **Borders on panel borders** — whole-panel boxes were drawn exactly on
   panel edges at width 6, overlapping panel corners.
5. **Screenshot text truncation** — findings titles were wrapped to 1 line
   with line 2 dropped: "SSRF: … internal service (guard" and
   "… readable and" lost their endings; verify/artifacts one-liners were
   cut silently mid-word.

## Fixes in v8.2

Highlight geometry rebuilt from `build_screenshots_v81.py` panel/row
coordinates (`build_video_v82.py` HIGHLIGHTS/BARS):

- Whole-panel boxes expanded **8px outside** panel borders — frames never
  sit on panel edges or text.
- Sub-panel shared edges placed in inter-row gaps: v8-detectors y=626
  (row-3 panel ends 618, row-4 starts 630); OSV y=560 (dep-row panel ends
  552) and footer box top y=950 (footer glyphs start ~969).
- Findings table: whole-panel frame + **left accent bar** (x=106–113,
  y=446–742) spanning the 6 critical rows in the empty left margin
  (panel edge 96, SEV text starts x=130) — covers no text at all.
  (First attempt used a shared edge at y=750; it grazed the IDOR URL
  descenders, so it was replaced with the bar before final encode.)
- Architecture: one frame per panel (4) + demo-proof panel frame; arrows
  sit in the gaps between frames.
- Verify: three separate panel frames instead of one box spanning the
  inter-panel gap.
- Style: border width 6 → 4, fill alpha 40 → 18, radius 22.
- Screenshots (`build_screenshots_v81.py` → `screenshots-v81/`): findings
  titles shrink-to-fit (25→19px) so "(guard fail-open)",
  "readable and writable" and "(cache poisoning)" render in full;
  dashboard titles shrink-to-fit; artifacts/verify one-liners truncate
  with a visible ellipsis instead of a silent mid-word cut.

Unchanged vs v8.1: motion-free (static frames, hard cuts), same 10
segments/order/narration (v8.1 audio cache reused → identical timeline
and SRT), loudnorm −14 LUFS, no burned-in captions.

## Verification (Dec 7, ~12:55–13:05 EET)

- **ffprobe**: final = h264 1920×1080 @30fps + AAC 48kHz stereo, 133.567s;
  preview = 1280×720, 133.567s, 3.41MB.
- **Frame check on the encoded final** (extracted t=2, 12, 24, 36, 50, 66,
  83, 98, 111, 122, 130s → `.video-work-v82/verify/`; every segment
  visually inspected, plus all 11 rendered frame PNGs):
  - Findings (t=50): frame outside panel, accent bar beside the 6
    critical rows, "/server-status" and all URLs fully visible, titles
    complete.
  - Dashboard/target (t=12/24): frames outside panels; score, summary and
    top-findings text untouched.
  - Trace (t=36): single outer frame, full trace visible.
  - v8 detectors (t=66): shared edge in the row gap; green footer clear.
  - Artifacts (t=83) / OSV (t=98) / Verify (t=111): panel frames outside
    borders; OSV footer framed without touching glyphs.
  - Architecture (t=122): 5 frames, arrows between them, no text covered.
  - Title/end card (t=2/130): clean, no burned captions.
  - No text covered or clipped by any frame in any segment.
- **No-motion spot check**: findings segment start (t=44) vs end (t=57)
  frame diff MAE 0.64 gray levels, 0.005% big-diff pixels (x264
  re-quantization only — same still-frame pipeline as v8.1).
- **Loudness**: −14.03 LUFS integrated, TP −1.30 dBTP, LRA 6.6 (v8.1:
  −14.03). **SRT**: byte-identical timings to v8.1 (same sha256).

## On approval

Replace the YouTube v8 upload (https://youtu.be/y2BTcwhJQDo) with v8.2 +
`aegisops-captions-v82.srt`, update Devpost embeds + GitHub README video
link, delete the motion version and v8.1 (per ashly's delete-old-videos
rule). v9/v10 videos must reuse this highlight geometry approach
(frames outside panels, edges in gaps, bars for dense tables).
