#!/usr/bin/env python3
"""Build AegisOps demo video v8.2: v8.1 with FIXED highlight frames.

ashly Dec 7 12:38 EET: fix the current version's video frames — v8.1's
highlight boxes overlap and cover text (e.g. the findings box bottom edge
at y=650 cut across table rows, hiding "/server-status" row text).
Changes vs build_video_v81.py:
  * Highlight geometry rebuilt from build_screenshots_v81.py panel/row
    coordinates: whole-panel boxes sit 8px OUTSIDE panel borders;
    sub-panel edges land in gaps between text rows (v8-detectors shared
    edge y=626 in the 618-630 row gap); the dense findings table uses a
    left accent bar in the empty margin instead of a sub-box edge.
  * Thinner borders (6 -> 4px), lighter fill (alpha 40 -> 18), radius 22
    matching the expanded panel corners.
  * Screenshots from screenshots-v81/ (build_screenshots_v81.py: findings
    titles shrink-to-fit instead of mid-phrase truncation).
Everything else identical to v8.1: motion-free (static frames, hard cuts),
same narration (audio cache reused -> identical timeline), loudnorm
-14 LUFS, SRT sidecar.
"""
import json, os, shutil, subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ROOT, ".video-work-v82")
PIPER = os.path.expanduser("~/tools/venvs/gemini-tts/bin/piper")
VOICE = os.path.join(ROOT, "voices/en_US-ryan-high.onnx")
W, H = 1920, 1080
BG = (5, 10, 20); PANEL = (19, 28, 48); PANEL2 = (13, 22, 40); BORDER = (38, 50, 77)
TEXT = (230, 237, 243); MUTED = (157, 178, 213); BLUE = (110, 168, 254)

SEGMENTS = [
    ("00-title", None, "AegisOps. Autonomous Security-Posture Agent."),
    ("01-dashboard", "01-dashboard.png", "Meet AegisOps, an autonomous security agent. Not another scanner: it finds, prioritizes, files the fix, and verifies closure."),
    ("02-target", "01-dashboard.png", "We point it at a demo shop with real-world mistakes: exposed secrets, unsafe cookies, wildcard CORS, and no security headers."),
    ("03-trace", "02-agent-trace.png", "Watch the loop: perceive with real tools, plan by severity and exposure, act by generating remediation artifacts, then verify against the fixed deployment."),
    ("04-findings", "03-findings.png", "Six criticals come first: exposed secrets and source, server status, actuator data, an SSRF that reads internal services, and unauthenticated order access."),
    ("05-v8", "08-v8-detectors.png", "Version eight adds seven detectors from current research: cache poisoning, IDOR matrices, spurious state transitions, race conditions, template injection, and incomplete-fix siblings. Each fires on the weak target and stays silent on the fixed one."),
    ("06-artifacts", "04-remediation-artifacts.png", "The agent drafts fourteen GitHub issues, hardening snippets for nginx and Apache, and a prioritized fix plan with exact retest commands. A human approves. The agent does the legwork."),
    ("07-osv", "05-osv-audit.png", "It also audits dependencies against the live OSV database. In this build environment OSV was unreachable, so the agent reports that honestly instead of inventing results."),
    ("08-verify", "06-verify-loop.png", "After fixes, AegisOps re-checks the deployment. Thirty-two findings resolved, zero regressions introduced. The only open item is the unavailable OSV lookup."),
    ("09-close", "07-architecture.png", "Posture score thirteen out of one hundred on the weak target, one hundred on the fixed web target. Thirty-three findings, twenty-two artifacts, fourteen tests green. AegisOps: security that runs itself."),
]

# Highlight regions rebuilt from build_screenshots_v81.py geometry.
# Whole-panel boxes are expanded 8px outside the panel border so the frame
# never sits on text; sub-panel shared edges sit in inter-row gaps:
#   findings y=750 (row-6 URL glyphs end ~745, row-7 title starts ~755)
#   v8 rows  y=626 (row-3 panel ends 618, row-4 panel starts 630)
#   osv      y=560 (dep row panel ends 552), footer box top 950 (glyphs 969+)
HIGHLIGHTS = {
    "01-dashboard": [[1202, 322, 1832, 458], [88, 472, 1832, 658]],
    "02-target": [[88, 322, 1188, 458], [88, 672, 1832, 1018]],
    "03-trace": [[88, 322, 1832, 1018]],
    "04-findings": [[88, 377, 1832, 1018]],
    "06-artifacts": [[88, 322, 908, 1018], [922, 322, 1832, 1018]],
    "05-v8": [[88, 322, 1832, 626], [88, 626, 1832, 1026]],
    "07-osv": [[88, 322, 1832, 560], [88, 950, 1832, 1018]],
    "08-verify": [[88, 322, 1832, 568], [88, 582, 938, 1018], [952, 582, 1832, 1018]],
    "09-close": [[88, 352, 494, 768], [528, 352, 934, 768], [968, 352, 1374, 768],
                 [1408, 352, 1814, 768], [88, 792, 1832, 1018]],
}

def font(size, bold=False):
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if bold else ''}.ttf", size)

def run(cmd, **kw):
    print("+", " ".join(cmd[:6]), "...", flush=True)
    subprocess.run(cmd, check=True, **kw)

def duration(path):
    out = subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                   "-of", "csv=p=0", path])
    return float(out)

def card(end=False):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([64, 48, 1856, 150], radius=18, fill=PANEL, outline=BORDER, width=2)
    d.text((96, 72), "AegisOps — Autonomous Security Agent", font=font(42, True), fill=TEXT)
    d.text((96, 118), "perceive → plan → act → verify", font=font(24), fill=MUTED)
    if not end:
        d.text((W//2, 390), "AegisOps", font=font(130, True), fill=TEXT, anchor="mm")
        d.text((W//2, 500), "Autonomous Security-Posture Agent", font=font(54, True), fill=BLUE, anchor="mm")
        d.text((W//2, 590), "Finds. Prioritizes. Fixes. Verifies.", font=font(40), fill=MUTED, anchor="mm")
        d.text((W//2, 680), "33 findings · 6 criticals · 22 artifacts · 32 verified closures", font=font(34, True), fill=TEXT, anchor="mm")
    else:
        d.text((W//2, 350), "AegisOps", font=font(130, True), fill=TEXT, anchor="mm")
        d.text((W//2, 460), "Security that runs itself.", font=font(58, True), fill=BLUE, anchor="mm")
        d.text((W//2, 570), "github.com/2t2ot/aegisops", font=font(38), fill=MUTED, anchor="mm")
        d.text((W//2, 630), "Live demo: 2t2ot.github.io/aegisops", font=font(34), fill=MUTED, anchor="mm")
    return img

# Left accent bars for dense tables where a sub-box edge would have to
# thread between text rows. Findings: bar spans the 6 critical rows
# (separators y=444..744) in the empty left margin (panel edge 96, SEV
# text starts x=130), so it covers no text at all.
BARS = {
    "04-findings": [[106, 446, 113, 742]],
}

def render_static_frame(name, base_img, out_png):
    """One static full frame: screenshot + highlight boxes/bars, fixed alpha."""
    frame = base_img.copy()
    d = ImageDraw.Draw(frame, "RGBA")
    for box in HIGHLIGHTS.get(name, []):
        d.rounded_rectangle(box, radius=22, fill=(110, 168, 254, 18),
                            outline=(110, 168, 254, 255), width=4)
    for bar in BARS.get(name, []):
        d.rounded_rectangle(bar, radius=3, fill=(110, 168, 254, 255))
    frame.save(out_png)

def encode_still(png, dur, out_path):
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
         "-loop", "1", "-t", f"{dur:.3f}", "-i", png,
         "-vf", "fps=30,format=yuv420p", "-c:v", "libx264",
         "-preset", "veryfast", "-crf", "20", "-r", "30", out_path])

def ts(s):
    ms = int(round(s * 1000)); h = ms // 3600000; ms %= 3600000
    m = ms // 60000; ms %= 60000; sec = ms // 1000; ms %= 1000
    return f"{h:02d}:{m:02d}:{sec:02d},{ms:03d}"

def main():
    os.makedirs(f"{WORK}/audio", exist_ok=True)
    os.makedirs(f"{WORK}/clips", exist_ok=True)
    os.makedirs(f"{WORK}/frames", exist_ok=True)
    # 1) Narration (identical Piper settings to v8)
    speech = []
    for name, _shot, text in SEGMENTS:
        raw = f"{WORK}/audio/{name}-raw.wav"
        proc_out = f"{WORK}/audio/{name}.wav"
        if os.path.exists(proc_out):
            speech.append(duration(proc_out))
            print(name, "speech (cached)", round(speech[-1], 2))
            continue
        for attempt in range(3):
            proc = subprocess.run([PIPER, "--model", VOICE, "--length-scale", "1.12",
                                   "--output_file", raw], input=text.encode())
            if proc.returncode == 0 and os.path.exists(raw):
                break
            print(f"piper attempt {attempt + 1} failed rc={proc.returncode}, retrying")
        else:
            raise RuntimeError(f"piper failed for {name}")
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", raw,
             "-af", "aresample=48000,pan=stereo|c0=c0|c1=c0,"
                    "silenceremove=start_periods=1:start_threshold=-45dB:start_silence=0.05,"
                    "areverse,silenceremove=start_periods=1:start_threshold=-45dB:start_silence=0.05,areverse",
             "-c:a", "pcm_s16le", proc_out])
        speech.append(duration(proc_out))
        print(name, "speech", round(speech[-1], 2))
    # 2) Segment durations: same dwell logic as v8 but NO xfade overlaps
    n = len(SEGMENTS)
    target_total = 132.0
    dwell_total = target_total - sum(speech)
    base_dwell = max(1.8, dwell_total / n)
    durations = []
    for i, s in enumerate(speech):
        dwell = base_dwell + (0.8 if i in (0, n - 1) else 0.0)
        durations.append(s + dwell)
    starts, acc = [], 0.0
    for d in durations:
        starts.append(acc)
        acc += d
    total = acc
    print("durations", [round(d, 2) for d in durations], "total", round(total, 2))
    print("starts", [round(s, 2) for s in starts])
    # 3) Static frames + still clips (09-close = two stills, hard cut at 62%)
    title_img, end_img = card(False), card(True)
    clips = []
    for i, (name, shot, _text) in enumerate(SEGMENTS):
        base = title_img if shot is None else Image.open(os.path.join(ROOT, "screenshots-v81", shot)).convert("RGB")
        if name == "09-close":
            png_a = f"{WORK}/frames/{name}-a.png"
            png_b = f"{WORK}/frames/{name}-b.png"
            render_static_frame(name, base, png_a)
            end_img.save(png_b)
            dur_a = durations[i] * 0.62
            dur_b = durations[i] - dur_a
            out_a, out_b = f"{WORK}/clips/{name}-a.mp4", f"{WORK}/clips/{name}-b.mp4"
            encode_still(png_a, dur_a, out_a)
            encode_still(png_b, dur_b, out_b)
            clips += [out_a, out_b]
        else:
            png = f"{WORK}/frames/{name}.png"
            render_static_frame(name, base, png)
            out = f"{WORK}/clips/{name}.mp4"
            encode_still(png, durations[i], out)
            clips.append(out)
        print("clip", name, "done")
    # 4) Hard-cut concat (no xfade)
    inputs = []
    for c in clips:
        inputs += ["-i", c]
    m = len(clips)
    fc = "".join(f"[{i}:v]" for i in range(m)) + f"concat=n={m}:v=1:a=0[vout]"
    video_track = f"{WORK}/video-track.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"] + inputs +
        ["-filter_complex", fc, "-map", "[vout]",
         "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-r", "30", video_track])
    # 5) Audio track + loudnorm (narration starts 0.5s into each segment, as v8)
    a_inputs, a_filters, labels = [], [], []
    for i, (name, _s, _t) in enumerate(SEGMENTS):
        a_inputs += ["-i", f"{WORK}/audio/{name}.wav"]
        delay = int((starts[i] + 0.5) * 1000)
        a_filters.append(f"[{i}:a]adelay={delay}|{delay}[a{i}]")
        labels.append(f"[a{i}]")
    fc = ";".join(a_filters) + ";" + "".join(labels) + f"amix=inputs={n}:normalize=0,apad,atrim=0:{total:.3f}[aout]"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"] + a_inputs +
        ["-filter_complex", fc, "-map", "[aout]", "-c:a", "pcm_s16le", f"{WORK}/narration-raw.wav"])
    meas = subprocess.run(["ffmpeg", "-hide_banner", "-i", f"{WORK}/narration-raw.wav",
                           "-af", "loudnorm=I=-14:TP=-1.0:LRA=11:print_format=json",
                           "-f", "null", "-"], capture_output=True, text=True)
    jtxt = meas.stderr[meas.stderr.index("{"):meas.stderr.rindex("}") + 1]
    m_ = json.loads(jtxt)
    ln = (f"loudnorm=I=-14:TP=-1.0:LRA=11:measured_I={m_['input_i']}:measured_TP={m_['input_tp']}"
          f":measured_LRA={m_['input_lra']}:measured_thresh={m_['input_thresh']}:offset={m_['target_offset']}:linear=true")
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", f"{WORK}/narration-raw.wav",
         "-af", ln + ",aresample=48000", "-c:a", "pcm_s16le", f"{WORK}/narration-norm.wav"])
    # 6) Mux (audio fade-out kept from v8; visual track is fully static)
    fout = total - 1.0
    final_tmp = f"{WORK}/demo-video-v82.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", video_track,
         "-i", f"{WORK}/narration-norm.wav",
         "-filter_complex", f"[1:a]afade=t=out:st={fout:.3f}:d=1.0[a]",
         "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
         "-ar", "48000", "-ac", "2", "-movflags", "+faststart", "-shortest", final_tmp])
    # 7) SRT on the hard-cut timeline (no 0.5s overlaps)
    srt_path = os.path.join(ROOT, "aegisops-captions-v82.srt")
    with open(srt_path, "w") as fh:
        for i, (name, _s, text) in enumerate(SEGMENTS):
            a = starts[i] + 0.5
            fh.write(f"{i + 1}\n{ts(a)} --> {ts(a + speech[i])}\n{text}\n\n")
    # 8) Full-length 720p preview for ashly approval + copy finals
    preview_tmp = f"{WORK}/preview-v82.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", final_tmp,
         "-vf", "scale=1280:720", "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
         "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", preview_tmp])
    shutil.copy(final_tmp, os.path.join(ROOT, "demo-video-v82.mp4"))
    os.makedirs(os.path.join(ROOT, "preview"), exist_ok=True)
    shutil.copy(preview_tmp, os.path.join(ROOT, "preview/preview-v82.mp4"))
    # 9) Timeline record for verification
    with open(f"{WORK}/timeline.json", "w") as fh:
        json.dump({"starts": starts, "durations": durations, "speech": speech,
                   "total": total}, fh, indent=2)
    print("TOTAL", round(total, 2))
    print("done")

if __name__ == "__main__":
    main()
