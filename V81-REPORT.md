# AegisOps video v8.1 — motion-free rebuild (Dec 7, 2026)

Trigger: ashly Dec 7 11:46 EET — "الفيديو في حاجات بتتحرك كده الغيها خالص شكلها مش لطيف"
(moving things in the v8 video look unappealing; remove them entirely).
Status: BUILT + VERIFIED. NOT published — awaiting ashly's approval of preview-v81 (media gate).

## Outputs

| File | Duration | Size | sha256 |
|---|---|---|---|
| `demo-video-v81.mp4` (1920×1080, 30fps, AAC 48kHz stereo) | 133.57s | 4,849,757 B | `aa54abf39f1e6bd5fd7727772d88429401928e8b8f7f3a27d709c0e048e0a5da` |
| `preview/preview-v81.mp4` (1280×720 full-length preview) | 133.57s | 3,370,369 B (≤20MB ✓) | `ab04a4e9f3b50b907f9d998696d0421ebb0cc901df9ba353ac9a5913cad7859c` |
| `aegisops-captions-v81.srt` | 10 cues | 1,903 B | `ae80cca58b3eed12a1a3f44f44df7aa4986a32dbafecf3e38bbfcbad23e147de` |
| Builder | `build_video_v81.py` (new; v8 script untouched) | | |

For scale: v8 was 27,286,057 B; v8.1 is 4.85 MB because every segment is a true still.

## Motion removed (v8 `build_video_v8.py` → v8.1)

1. **Slow zoom-in** — v8 lines 105–110 (`scale = lerp(1.0, 0.965, t)`, center-crop + resize every frame). Removed: frames are the full 1920×1080 screenshot, unscaled, for the whole segment.
2. **Moving highlight sweep** — v8 `highlight_box()` (lines ~90–98) interpolated the highlight rectangle between regions via `lerp_box`. Removed: all of a segment's highlight boxes are drawn once, statically, at fixed alpha 40 (v8's pulsing `alpha = 26 + 14*sin(t*π*4)`, line ~123, also removed).
3. **Trace line-reveal** — v8 lines ~115–119 covered unrevealed trace lines with a shrinking panel rectangle. Removed: the full agent trace is visible from frame 1, with one static outline box.
4. **0.5s crossfades** — v8 xfade chain (lines ~191–198). Removed: segments join with hard cuts (ffmpeg `concat` filter).
5. **Timeline overlaps** — v8 overlapped segments by 0.5s (starts/dwell math). Removed: v8.1 starts are exact cumulative sums; SRT retimed to match (no overlaps).

Kept (not motion): the 09-close architecture → end-card change remains an instant hard cut at 62% of the segment (as in v8, it was already an instant swap); the 1s audio fade-out at the very end (audio only, from v8).

## Unchanged vs v8

- Same `screenshots-v8/` images, same 10 segments in the same order, same narration text.
- Same Piper voice (`en_US-ryan-high`, `--length-scale 1.12`) and silence-trim chain. Note: `.video-work-v8/` had been cleaned, so narration was regenerated with identical settings rather than reused from cache.
- Same loudnorm target −14 LUFS (two-pass measured), AAC 192k, faststart.
- Same total runtime: 133.57s (v8: 133.60s). Dwell math adjusted only to remove the 9×0.5s overlaps.
- No burned-in captions (SRT sidecar only), per ashly's standing rule.

Segment starts (hard-cut timeline): 0.00, 6.81, 18.99, 30.42, 43.55, 57.97, 76.22, 91.01, 105.22, 117.40. Narration begins 0.5s into each segment, as in v8.

## Verification (all run Dec 7, ~11:57–12:00 EET)

- **ffprobe**: final = h264 1920×1080 @30fps + AAC 48kHz stereo, 133.567s; preview = h264 1280×720 + AAC, 133.567s, 3.37MB.
- **No-motion proof** (frame diffs on the encoded final):
  - Within-segment start-vs-end mean absolute difference: 0.69–0.87 gray levels (0–255 scale); pixels differing by >30 levels: <0.5%. Same-GOP frames: MAE 0.0000–0.0237. This residual is x264 keyframe re-quantization on detailed screenshots — sub-visible, no geometric shift (a 1px zoom drift would produce orders of magnitude more).
  - Flat-card segments (title, end card): 0.01% differing pixels.
  - Hard-cut control (last frame of seg 01 vs first of seg 02): MAE 16.2, 50% big-diff pixels — cuts are real cuts.
- **Sample frames** extracted at t=2, 12, 36, 66, 98, 128s (`.video-work-v81/verify/`): full-frame screenshots, static highlight boxes, full trace visible, no burned captions, framing identical start-vs-end.
- **Loudness**: final measures **−14.03 LUFS** integrated, TP −1.30 dBTP, LRA 6.6 (v8 measured −14.02).
- **SRT sanity**: cue 1 `00:00:00,500 → 00:00:03,553`; cue 10 `00:01:57,897 → 00:02:10,343` (ends before 133.57s); every cue start = segment start + 0.5s, end = start + speech duration; no overlaps.

## Notes for v9 (not edited here — v9 worker owns those files)

- `build_video_v9.py` must apply the same motion-free rules (no zoom, no crossfades, no animated highlights/reveals) before its preview goes to ashly. v8.1's `render_static_frame` + `concat` approach can be copied directly.
- If v8.1 is approved: replace the YouTube v8 upload (https://youtu.be/y2BTcwhJQDo) with v8.1 + `aegisops-captions-v81.srt`, update Devpost embeds, then delete the motion version (per ashly's delete-old-videos rule).
