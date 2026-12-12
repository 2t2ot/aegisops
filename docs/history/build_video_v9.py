#!/usr/bin/env python3
"""Build AegisOps demo video v7: animated walkthrough, no burned captions.

Static frames + hard cuts only (ashly Dec 7 11:46 EET: no zoom, no
crossfades, no animated highlights). Piper narration, loudnorm -14 LUFS, SRT.
Encodes under /tmp/aegis-v7, then copies finals into the project.
"""
import json, math, os, shutil, subprocess, sys
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ROOT, ".video-work-v9")
PIPER = os.path.expanduser("~/tools/venvs/gemini-tts/bin/piper")
VOICE = os.path.join(ROOT, "voices/en_US-ryan-high.onnx")
W, H, FPS = 1920, 1080, 15
BG = (5, 10, 20); PANEL = (19, 28, 48); PANEL2 = (13, 22, 40); BORDER = (38, 50, 77)
TEXT = (230, 237, 243); MUTED = (157, 178, 213); BLUE = (110, 168, 254)

SEGMENTS = [
    ("00-hook", None, "Thirteen out of one hundred. Then AegisOps fixed it, re-probed it, and proved one hundred. This is the agent that proves its fixes."),
    ("01-dashboard", "01-dashboard.png", "Meet AegisOps, a live web posture agent. Twenty-six probes, forty-three findings, thirty-seven remediation artifacts. Not another scanner: it finds, prioritizes, fixes, and verifies."),
    ("02-trace", "02-agent-trace.png", "Watch the loop: perceive the live deployment, plan by severity and exposure with OWASP and CWE tags, act by generating fixes, then verify against the fixed deployment."),
    ("03-findings", "03-findings.png", "Seven criticals come first: exposed secrets, an SSRF that reads internal services, unauthenticated order access, and an unsigned JWT accepted as admin."),
    ("04-probes", "07-sarif-owasp.png", "Version nine runs twenty-six probes mapped to the OWASP Top Ten: JWT confusion, path traversal, mass assignment, object injection, GraphQL introspection, reset poisoning, races, and cache poisoning. Each fires on the weak target and stays silent on the fixed one."),
    ("05-artifacts", "04-remediation-artifacts.png", "The agent emits SARIF, a downloadable patch, nginx and Apache hardening configs, and twenty-five GitHub issue drafts. A human approves. The agent does the legwork."),
    ("06-eval", "08-eval-drift.png", "It measured fourteen real public sites in passive mode, and its drift monitor caught a seeded change: an XSS fix and a newly exposed cloud credential, in one diff."),
    ("07-verify", "05-verify-loop.png", "After fixes, AegisOps re-probes the deployment. Thirty-eight findings resolved, zero regressions. Five dependency advisories stay open until packages upgrade, shown honestly."),
    ("08-close", "06-architecture.png", "Static scanners report what might be wrong. AegisOps proves what actually closed: thirteen to one hundred, verified on the live deployment. AegisOps: security that runs itself."),
]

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
    d.text((96, 72), "AegisOps — Live Web Posture Agent", font=font(42, True), fill=TEXT)
    d.text((96, 118), "perceive → plan → act → verify → drift-monitor", font=font(24), fill=MUTED)
    if not end:
        d.text((W//2, 390), "AegisOps", font=font(130, True), fill=TEXT, anchor="mm")
        d.text((W//2, 500), "Autonomous Security-Posture Agent", font=font(54, True), fill=BLUE, anchor="mm")
        d.text((W//2, 590), "Finds. Prioritizes. Fixes. Verifies.", font=font(40), fill=MUTED, anchor="mm")
        d.text((W//2, 680), "13 → 100 · 43 findings · 26 probes · 38 verified closures", font=font(34, True), fill=TEXT, anchor="mm")
    else:
        d.text((W//2, 350), "AegisOps", font=font(130, True), fill=TEXT, anchor="mm")
        d.text((W//2, 460), "Security that runs itself.", font=font(58, True), fill=BLUE, anchor="mm")
        d.text((W//2, 570), "github.com/2t2ot/aegisops", font=font(38), fill=MUTED, anchor="mm")
        d.text((W//2, 630), "The only agent that proves its fixes on the live deployment", font=font(34, True), fill=TEXT, anchor="mm")
    return img

def lerp(a, b, t):
    return a + (b - a) * t

def lerp_box(a, b, t):
    return [lerp(a[i], b[i], t) for i in range(4)]

HIGHLIGHTS = {
    "01-dashboard": [[96, 330, 900, 640], [940, 330, 1824, 640]],
    "04-probes": [[96, 330, 900, 1010], [940, 330, 1824, 1010]],
    "04-findings": [[96, 385, 1824, 650], [96, 385, 1824, 1010]],
    "06-artifacts": [[96, 330, 900, 1010], [930, 330, 1824, 1010]],
    "06-eval": [[96, 330, 1100, 1010], [1140, 330, 1824, 1010]],
    "03-findings": [[96, 330, 1824, 650], [96, 650, 1824, 1010]],
    "07-verify": [[96, 330, 1824, 600], [96, 640, 1824, 1010]],
    "08-close": [[96, 360, 520, 660], [520, 360, 1400, 660], [1400, 360, 1824, 660]],
}

def static_frame(name, img):
    """One static frame: base image + a single fixed outline (no motion)."""
    frame = img.copy()
    d = ImageDraw.Draw(frame, "RGBA")
    if name == "02-trace":
        box = [96, 330, 1824, 1010]
    else:
        boxes = HIGHLIGHTS.get(name)
        box = boxes[0] if boxes else None
    if box:
        d.rounded_rectangle(box, radius=16, fill=(110, 168, 254, 30),
                            outline=(110, 168, 254, 255), width=6)
    return frame

def render_segment(name, base_img, dur, out_path, end_img=None):
    """Static clip: loop one still (close segment hard-cuts to end card at 62%)."""
    png_a = f"{WORK}/still-{name}-a.png"
    static_frame(name, base_img).save(png_a)
    enc = ["-vf", "fps=30,format=yuv420p", "-c:v", "libx264",
           "-preset", "veryfast", "-crf", "20", "-r", "30"]
    if end_img is None:
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
             "-loop", "1", "-framerate", "30", "-i", png_a, "-t", f"{dur:.3f}"] + enc + [out_path])
    else:
        png_b = f"{WORK}/still-{name}-b.png"
        end_img.save(png_b)
        d1 = dur * 0.62
        d2 = dur - d1
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
             "-loop", "1", "-framerate", "30", "-t", f"{d1:.3f}", "-i", png_a,
             "-loop", "1", "-framerate", "30", "-t", f"{d2:.3f}", "-i", png_b,
             "-filter_complex",
             "[0:v]fps=30,format=yuv420p[a];[1:v]fps=30,format=yuv420p[b];[a][b]concat=n=2:v=1:a=0[v]",
             "-map", "[v]", "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-r", "30", out_path])

def ts(s):
    ms = int(round(s * 1000)); h = ms // 3600000; ms %= 3600000
    m = ms // 60000; ms %= 60000; sec = ms // 1000; ms %= 1000
    return f"{h:02d}:{m:02d}:{sec:02d},{ms:03d}"

def main():
    os.makedirs(f"{WORK}/audio", exist_ok=True); os.makedirs(f"{WORK}/clips", exist_ok=True)
    # 1) Narration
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
    # 2) Segment durations: adaptive dwell, hard cuts (no xfade overlap)
    n = len(SEGMENTS)
    target_total = 138.0
    dwell_total = target_total - sum(speech)
    base_dwell = max(1.8, dwell_total / n)
    durations = []
    for i, s in enumerate(speech):
        dwell = base_dwell + (0.8 if i in (0, n - 1) else 0.0)
        durations.append(s + dwell)
    starts, acc = [], 0.0
    for i, d in enumerate(durations):
        starts.append(acc)
        acc += d
    total = acc
    print("durations", [round(d, 2) for d in durations], "total", round(total, 2))
    # 3) Segment clips
    title_img, end_img = card(False), card(True)
    clips = []
    for i, (name, shot, _text) in enumerate(SEGMENTS):
        base = title_img if shot is None else Image.open(os.path.join(ROOT, "screenshots-v9", shot)).convert("RGB")
        out = f"{WORK}/clips/{name}.mp4"
        if os.path.exists(out) and abs(duration(out) - durations[i]) < 1.0:
            clips.append(out)
            print("clip", name, "cached")
            continue
        render_segment(name, base, durations[i], out, end_img=end_img if name == "08-close" else None)
        clips.append(out)
        print("clip", name, "done")
    # 4) Hard-cut assembly (concat filter; no crossfades)
    inputs = []
    for c in clips:
        inputs += ["-i", c]
    fc_v = "".join(f"[{i}:v]" for i in range(n)) + f"concat=n={n}:v=1:a=0[vout]"
    video_track = f"{WORK}/video-track.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"] + inputs +
        ["-filter_complex", fc_v, "-map", "[vout]",
         "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-r", "30", video_track])
    # 5) Audio track + loudnorm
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
    m = json.loads(jtxt)
    ln = (f"loudnorm=I=-14:TP=-1.0:LRA=11:measured_I={m['input_i']}:measured_TP={m['input_tp']}"
          f":measured_LRA={m['input_lra']}:measured_thresh={m['input_thresh']}:offset={m['target_offset']}:linear=true")
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", f"{WORK}/narration-raw.wav",
         "-af", ln + ",aresample=48000", "-c:a", "pcm_s16le", f"{WORK}/narration-norm.wav"])
    # 6) Mux
    fout = total - 1.0
    final_tmp = f"{WORK}/demo-video-v9.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", video_track,
         "-i", f"{WORK}/narration-norm.wav",
         "-filter_complex", f"[1:a]afade=t=out:st={fout:.3f}:d=1.0[a]",
         "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
         "-ar", "48000", "-ac", "2", "-movflags", "+faststart", "-shortest", final_tmp])
    # 7) SRT
    srt_path = os.path.join(ROOT, "aegisops-captions-v9.srt")
    with open(srt_path, "w") as fh:
        for i, (name, _s, text) in enumerate(SEGMENTS):
            a = starts[i] + 0.5
            fh.write(f"{i + 1}\n{ts(a)} --> {ts(a + speech[i])}\n{text}\n\n")
    # 8) Preview clip + copy finals
    preview_tmp = f"{WORK}/preview-v9.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-ss", f"{starts[3]:.2f}", "-t", "25",
         "-i", final_tmp, "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
         "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", preview_tmp])
    shutil.copy(final_tmp, os.path.join(ROOT, "demo-video-v9.mp4"))
    os.makedirs(os.path.join(ROOT, "preview"), exist_ok=True)
    shutil.copy(preview_tmp, os.path.join(ROOT, "preview/preview-v9.mp4"))
    # 8b) Thumbnail with score delta
    th = Image.new("RGB", (W, H), BG)
    td = ImageDraw.Draw(th)
    td.text((96, 120), "AegisOps", font=font(90, True), fill=TEXT)
    td.text((96, 230), "Live Web Posture Agent", font=font(48, True), fill=BLUE)
    td.text((96, 420), "13", font=font(260, True), fill=(255, 107, 107))
    td.text((560, 520), "→", font=font(160, True), fill=TEXT)
    td.text((760, 420), "100", font=font(260, True), fill=(140, 233, 154))
    td.text((96, 780), "43 findings · 26 probes · 38 verified closures", font=font(44, True), fill=TEXT)
    td.text((96, 850), "The agent that proves its fixes", font=font(40), fill=MUTED)
    th.save(os.path.join(ROOT, "thumbnail-v9.png"))
    # 9) Verification frames
    for t in [5, 40, 70, 100, 125]:
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-ss", str(t),
             "-i", final_tmp, "-frames:v", "1", f"{WORK}/frame-{t}.jpg"])
    print("TOTAL", round(total, 2))
    print("done")

if __name__ == "__main__":
    main()
