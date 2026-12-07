# AegisOps demo video — audio diagnosis & fix report (Dec 7, 2026)

Video in question: https://youtu.be/uMVsHqUkz3M (uploaded from `demo-video.mp4`)

## What was wrong with v1 (measured on the local source, which is what YouTube transcoded)

| Defect | Evidence |
|---|---|
| **Corrupt AAC stream** | Decoder errors during playback analysis: `channel element 2.12 is not allocated`, `Reserved bit set`, `Prediction is not allowed in AAC-LC`, `Error submitting packet to decoder: Invalid data found` — audible as glitches/dropouts |
| **Severe clipping** | True peak **+30.25 dBTP**; max_volume 0.0 dB with 8,121 samples at 0 dB; integrated loudness **+6.84 LUFS** (YouTube target is −14) — distorted, harsh audio |
| **Half the video silent** | Silence detection: narration ends at 60.9s; **62.0s of silence** from 60.9s to the 122.9s end. Slides for segments 5–8 play with no voice at all |
| **Starved bitrate** | AAC LC stereo at **45.3 kb/s**, 44.1 kHz — far below the 128–192 kb/s needed for clean stereo speech; muffled/robotic artifacts |
| **Wild level swings** | Loudness range 28.4 LU; mean −21.9 dB while peaks clip at 0 dB |

YouTube transcodes what it receives; it cannot repair a corrupt, clipped, half-silent source, so all five defects carried straight into the published video.

## The fix (v2)

- **New narration**: Piper neural TTS, voice `en_US-ryan-high` (edge-tts was attempted first; the VM egress proxy breaks its WebSocket handshake, so Piper was used). All 9 lines re-recorded (title + 8 script segments, text matched to the burned-in captions), pace length_scale 1.12.
- **Re-timed slides**: original slide images extracted from v1 (captions preserved), each slide now held for its narration + reading dwell; narration spans the full runtime.
- **Loudness**: two-pass `loudnorm` to **−14 LUFS, true peak ≤ −1.0 dBTP** (YouTube target), 48 kHz stereo AAC at 192 kb/s encode.

## Before / after

| Metric | v1 (broken) | v2 (fixed) |
|---|---|---|
| Integrated loudness | +6.84 LUFS | **−14.02 LUFS** |
| True peak | +30.25 dBTP | **−1.30 dBTP** |
| Max sample peak | 0.0 dB (clipping) | −1.3 dB (no clipping) |
| Audio codec | AAC LC 44.1 kHz, 45.3 kb/s, decode errors | AAC 48 kHz stereo, 192 kb/s encode, zero decode errors |
| Narration coverage | 0–61s of 123s (62s silent) | Full 122.4s runtime |
| Duration | 122.9s | 122.4s (2:02) |
| Video | 1920×1080 H.264 | 1920×1080 H.264 (same slides/captions) |

## Deliverables (awaiting user approval — nothing uploaded)

- Full video: `demo-video-v2.mp4`
- Preview clip + audio sample: `preview/preview-v2-first25-dec7-0345.mp4`, `preview/preview-v2-audio-sample-dec7-0345.mp3`
- This report: `AUDIO-FIX-REPORT.md`

Verification: ffprobe clean; loudnorm re-measured on final file (−14.02 LUFS / −1.30 dBTP); full decode pass with zero errors; frames at 0:10 / 0:40 / 1:30 confirm captions visible and synced to narration.
