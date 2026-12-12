#!/usr/bin/env python3
"""Build AegisOps demo video v7: animated walkthrough, no burned captions.

Per-segment PIL frames (slow zoom + highlight sweep; trace lines reveal),
ffmpeg crossfades, Piper narration, loudnorm -14 LUFS, SRT sidecar.
Encodes under /tmp/aegis-v7, then copies finals into the project.
"""
import json, math, os, shutil, subprocess, sys
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ROOT, ".video-work-v8")
PIPER = os.path.expanduser("~/tools/venvs/gemini-tts/bin/piper")
VOICE = os.path.join(ROOT, "voices/en_US-ryan-high.onnx")
W, H, FPS = 1920, 1080, 15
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

def lerp(a, b, t):
    return a + (b - a) * t

def lerp_box(a, b, t):
    return [lerp(a[i], b[i], t) for i in range(4)]

HIGHLIGHTS = {
    "01-dashboard": [[1210, 330, 1824, 450], [96, 480, 1824, 650]],
    "02-target": [[96, 330, 1180, 450], [96, 680, 1824, 1010]],
    "04-findings": [[96, 385, 1824, 650], [96, 385, 1824, 1010]],
    "06-artifacts": [[96, 330, 900, 1010], [930, 330, 1824, 1010]],
    "05-v8": [[96, 330, 1824, 650], [96, 650, 1824, 1010]],
    "07-osv": [[96, 470, 1824, 700], [96, 700, 1824, 960]],
    "08-verify": [[96, 330, 1824, 560], [96, 590, 1824, 1010]],
    "09-close": [[96, 360, 520, 760], [520, 360, 1400, 760], [1400, 360, 1824, 760]],
}

def highlight_box(name, t):
    boxes = HIGHLIGHTS.get(name)
    if not boxes:
        return None
    if len(boxes) == 1:
        return boxes[0]
    seg = t * (len(boxes) - 1)
    i = min(int(seg), len(boxes) - 2)
    return lerp_box(boxes[i], boxes[i + 1], seg - i)

def render_segment(name, base_img, dur, out_path, end_img=None):
    frames = max(1, int(round(dur * FPS)))
    cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
           "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS),
           "-i", "-", "-vf", "fps=30,format=yuv420p", "-c:v", "libx264",
           "-preset", "veryfast", "-crf", "20", "-r", "30", out_path]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    for fi in range(frames):
        t = fi / max(1, frames - 1)
        img = base_img
        if end_img is not None and t > 0.62:
            img = end_img
        # slow zoom-in: crop window shrinks to 96.5%
        scale = lerp(1.0, 0.965, t)
        cw, ch = int(W * scale), int(H * scale)
        x0, y0 = (W - cw) // 2, (H - ch) // 2
        frame = img.crop((x0, y0, x0 + cw, y0 + ch)).resize((W, H), Image.LANCZOS)
        # map highlight coords through the zoom crop
        def mx(x): return (x - x0) / scale
        def my(y): return (y - y0) / scale
        d = ImageDraw.Draw(frame, "RGBA")
        if name == "03-trace":
            revealed = min(11, int(t * 12) + 1)
            cover_y = 365 + revealed * 50
            if cover_y < 925:
                d.rectangle([mx(96), my(cover_y), mx(1824), my(925)], fill=PANEL2 + (255,))
            box = [96, 330, 1824, 1010]
        else:
            box = highlight_box(name, t)
        if box and not (end_img is not None and t > 0.62):
            bx = [mx(box[0]), my(box[1]), mx(box[2]), my(box[3])]
            alpha = int(26 + 14 * math.sin(t * math.pi * 4))
            d.rounded_rectangle(bx, radius=16, fill=(110, 168, 254, alpha),
                                outline=(110, 168, 254, 255), width=6)
        proc.stdin.write(frame.tobytes())
    proc.stdin.close()
    proc.wait()
    if proc.returncode != 0:
        raise RuntimeError(f"segment encode failed: {name}")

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
    # 2) Segment durations: adaptive dwell to land ~124s after 0.5s xfades
    n = len(SEGMENTS)
    target_total = 132.0
    dwell_total = target_total - sum(speech) + 0.5 * (n - 1)
    base_dwell = max(1.8, dwell_total / n)
    durations = []
    for i, s in enumerate(speech):
        dwell = base_dwell + (0.8 if i in (0, n - 1) else 0.0)
        durations.append(s + dwell)
    starts, acc = [], 0.0
    for i, d in enumerate(durations):
        starts.append(acc)
        acc += d - (0.5 if i < n - 1 else 0.0)
    total = acc
    print("durations", [round(d, 2) for d in durations], "total", round(total, 2))
    # 3) Segment clips
    title_img, end_img = card(False), card(True)
    clips = []
    for i, (name, shot, _text) in enumerate(SEGMENTS):
        base = title_img if shot is None else Image.open(os.path.join(ROOT, "screenshots-v8", shot)).convert("RGB")
        out = f"{WORK}/clips/{name}.mp4"
        if os.path.exists(out) and duration(out) > 2:
            clips.append(out)
            print("clip", name, "cached")
            continue
        render_segment(name, base, durations[i], out, end_img=end_img if name == "09-close" else None)
        clips.append(out)
        print("clip", name, "done")
    # 4) Crossfade chain
    inputs, filters = [], []
    for c in clips:
        inputs += ["-i", c]
    prev = "0:v"
    offset = durations[0] - 0.5
    for i in range(1, n):
        label = f"x{i}"
        filters.append(f"[{prev}][{i}:v]xfade=transition=fade:duration=0.5:offset={offset:.3f}[{label}]")
        prev = label
        offset += durations[i] - 0.5
    video_track = f"{WORK}/video-track.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"] + inputs +
        ["-filter_complex", ";".join(filters), "-map", f"[{prev}]",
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
    final_tmp = f"{WORK}/demo-video-v8.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", video_track,
         "-i", f"{WORK}/narration-norm.wav",
         "-filter_complex", f"[1:a]afade=t=out:st={fout:.3f}:d=1.0[a]",
         "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
         "-ar", "48000", "-ac", "2", "-movflags", "+faststart", "-shortest", final_tmp])
    # 7) SRT
    srt_path = os.path.join(ROOT, "aegisops-captions-v8.srt")
    with open(srt_path, "w") as fh:
        for i, (name, _s, text) in enumerate(SEGMENTS):
            a = starts[i] + 0.5
            fh.write(f"{i + 1}\n{ts(a)} --> {ts(a + speech[i])}\n{text}\n\n")
    # 8) Preview clip + copy finals
    preview_tmp = f"{WORK}/preview-v8.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-ss", f"{starts[5]:.2f}", "-t", "25",
         "-i", final_tmp, "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
         "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", preview_tmp])
    shutil.copy(final_tmp, os.path.join(ROOT, "demo-video-v8.mp4"))
    os.makedirs(os.path.join(ROOT, "preview"), exist_ok=True)
    shutil.copy(preview_tmp, os.path.join(ROOT, "preview/preview-v8.mp4"))
    # 9) Verification frames
    for t in [5, 40, 70, 100, 125]:
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-ss", str(t),
             "-i", final_tmp, "-frames:v", "1", f"{WORK}/frame-{t}.jpg"])
    print("TOTAL", round(total, 2))
    print("done")

if __name__ == "__main__":
    main()
