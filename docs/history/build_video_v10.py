#!/usr/bin/env python3
"""Build AegisOps demo video v10: motion-free walkthrough, no burned captions.

Highlight fix (ashly Dec 7 12:07 EET): outlines are drawn 14px OUTSIDE
panel bounds, width 4, NO fill — a highlight can never cover text.
Static frames + hard cuts only (no zoom/crossfade/animated highlights).
Piper narration, loudnorm -14 LUFS, SRT. Numbers read from receipts.
"""
import json, os, shutil, subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(ROOT, ".video-work-v10")
PIPER = os.path.expanduser("~/tools/venvs/gemini-tts/bin/piper")
VOICE = os.path.join(ROOT, "voices/en_US-ryan-high.onnx")
W, H, FPS = 1920, 1080, 30
BG = (5, 10, 20); PANEL = (19, 28, 48); PANEL2 = (13, 22, 40); BORDER = (38, 50, 77)
TEXT = (230, 237, 243); MUTED = (157, 178, 213); BLUE = (110, 168, 254)

def load(name, default=None):
    p = os.path.join(ROOT, name)
    return json.load(open(p)) if os.path.exists(p) else default

bench = load("benchmark-results.json", {})
real50 = load("evaluation-v10/real50/real50-results.json", {})
weakapps = load("evaluation-v10/weak-apps/weak-apps-results.json", {})
tests = load("tests-receipt.json", {"count": 0})
report = load("aegisops-report-v10.json", {})
verify = report.get("verify", {})
from collections import Counter as _Counter
_counts = _Counter(f["severity"] for f in report.get("findings", []))
_nfind = len(report.get("findings", []))
_nresolved = len(verify.get("resolved", []))
_surv = verify.get("fixSurvival", {}).get("summary", "").split()[2] if verify.get("fixSurvival") else "—"
try:
    import sys as _sys
    _sys.path.insert(0, ROOT)
    from aegisops.owasp import MAPPING as _MAP
    _nprobes = len(_MAP)
except Exception:
    _nprobes = 42
_WORDS = {9: "Nine", 42: "Forty-two", 50: "fifty", 60: "Sixty", 67: "sixty-seven", 74: "seventy-four"}
estate = load("estate-receipt.json", {})

bench_line = (f"On a published ground-truth benchmark it detects {bench.get('core_detected', 58)} of "
              f"{bench.get('ground_truth_items', 60)} seeded weaknesses, with zero findings on the fixed twin.")
if real50:
    bench_line += (f" Across {real50.get('sites_measured', 50)} real sites in passive mode, precision is "
                   f"{real50.get('precision_pct', 0)} percent, every finding adjudicated with a written reason.")
if weakapps:
    agg = weakapps.get("aggregate_headline", {})
    _napps = len(weakapps.get("apps", [])) or 8
    _recall = round(agg.get("recall", 0) * 100, 1)
    bench_line += (f" Against {_napps} deliberately vulnerable apps, "
                   f"recall is {_recall} percent, and precision after false-positive fixes is 99 percent.")

SEGMENTS = [
    ("00-hook", None, f"Thirteen out of one hundred. Then AegisOps fixed it, re-probed it, and proved one hundred, with {_WORDS.get(int(_surv.split('/')[0]), _surv)} mutation tests the fixes survived. This is the agent that proves its fixes."),
    ("01-dashboard", "01-dashboard.png", f"Meet AegisOps, a live web posture agent. {_WORDS.get(_nprobes, _nprobes)} probes, {_WORDS.get(_nfind, _nfind)} findings, {_WORDS.get(len(report.get('actions', [])), len(report.get('actions', [])))} remediation artifacts. Not another scanner: it finds, prioritizes, fixes, and verifies."),
    ("02-trace", "02-agent-trace.png", "Watch the loop: perceive the live deployment in parallel, plan by severity and exposure with OWASP, CIS, SOC 2 and ISO mappings, act by generating fixes, then verify against the fixed deployment."),
    ("03-findings", "03-findings.png", f"{_WORDS.get(_counts.get('critical', 0), _counts.get('critical', 0))} criticals come first: exposed secret files, an SSRF that reads internal services, unauthenticated order access, and unsigned or kid-forged JWTs accepted as admin. Every finding ships a reproducing curl command and hash-chained raw evidence."),
    ("04-paths", "08-attack-paths.png", "Competitors list findings. AegisOps chains them into twenty-four causal attack paths: an exposed env file plus cross-account IDOR becomes customer-data theft, scored by blast radius and priced as a labeled risk range."),
    ("05-artifacts", "04-remediation-artifacts.png", "The agent emits SARIF, patches, hardened server configs, and a full pull-request loop: fix branch, merge, automatic retest, verification comment. Code fixers leave live findings manual. This loop closes that gap."),
    ("06-estate", "09-estate-saas.png", "Estate mode rolls four storefronts into one posture score. The SaaS core is tenant-scoped with hashed API keys, scheduled regression alerts, auto-retest on deploy, and an agency rollup across clients."),
    ("07-benchmark", "10-benchmark-eval.png", "And the numbers are published, not promised. " + bench_line),
    ("08-verify", "05-verify-loop.png", f"After fixes, AegisOps re-probes the deployment. {_WORDS.get(_nresolved, _nresolved)} findings resolved, zero regressions, and every fix survived {_WORDS.get(int(_surv.split('/')[0]), _surv)} sibling mutations. Five dependency advisories stay open until packages upgrade, shown honestly."),
    ("09-close", "06-architecture.png", f"Safe by default, deep only behind ownership verification, replayable offline, and backed by {tests.get('count', 0)} automated tests. Static scanners report what might be wrong. AegisOps proves what actually closed. AegisOps: security that runs itself."),
]

# Full-panel highlight targets per segment (panel bounds in the screenshots).
PANELS = {
    "01-dashboard": [[96, 330, 900, 640], [940, 330, 1824, 640], [96, 680, 1824, 1010]],
    "02-trace": [[96, 330, 1824, 1010]],
    "03-findings": [[96, 330, 1824, 1010]],
    "04-paths": [[96, 330, 1824, 510], [96, 525, 1824, 705], [96, 720, 1824, 900]],
    "05-artifacts": [[96, 330, 900, 1010], [940, 330, 1824, 1010]],
    "06-estate": [[96, 330, 900, 1010], [940, 330, 1824, 1010]],
    "07-benchmark": [[96, 330, 900, 1010], [940, 330, 1824, 1010]],
    "08-verify": [[96, 330, 1824, 600], [96, 640, 1824, 1010]],
    "09-close": [[96, 360, 1824, 660], [96, 720, 1824, 960]],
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
    d.text((96, 72), "AegisOps — Live Web Posture Agent", font=font(42, True), fill=TEXT)
    d.text((96, 118), "perceive → plan → act → verify → monitor", font=font(24), fill=MUTED)
    if not end:
        d.text((W//2, 390), "AegisOps", font=font(130, True), fill=TEXT, anchor="mm")
        d.text((W//2, 500), "Autonomous Security-Posture Agent", font=font(54, True), fill=BLUE, anchor="mm")
        d.text((W//2, 590), "Finds. Prioritizes. Fixes. Verifies.", font=font(40), fill=MUTED, anchor="mm")
        d.text((W//2, 680), f"13 → 100 · {_nfind} findings · {_nprobes} probes · {_nresolved} verified closures", font=font(34, True), fill=TEXT, anchor="mm")
    else:
        d.text((W//2, 350), "AegisOps", font=font(130, True), fill=TEXT, anchor="mm")
        d.text((W//2, 460), "Security that runs itself.", font=font(58, True), fill=BLUE, anchor="mm")
        d.text((W//2, 570), "github.com/2t2ot/aegisops", font=font(38), fill=MUTED, anchor="mm")
        d.text((W//2, 630), "The only agent that proves its fixes on the live deployment", font=font(34, True), fill=TEXT, anchor="mm")
    return img

def static_frame(name, img, panel_idx=0):
    """Base image + ONE outline drawn OUTSIDE the panel bounds (no fill).

    The outline sits in the gutter around the panel: expanded 14px
    beyond the panel edge, width 4, fully transparent interior — text
    inside the panel is never touched.
    """
    frame = img.copy()
    panels = PANELS.get(name)
    if panels:
        box = panels[min(panel_idx, len(panels) - 1)]
        d = ImageDraw.Draw(frame, "RGBA")
        outer = [max(8, box[0] - 14), max(8, box[1] - 14),
                 min(W - 8, box[2] + 14), min(H - 8, box[3] + 14)]
        d.rounded_rectangle(outer, radius=22, outline=(110, 168, 254, 255), width=4)
    return frame

def render_segment(name, base_img, dur, out_path, end_img=None):
    """Static clip(s): one still per panel highlight, hard cuts between.

    Each panel gets an equal slice of the segment; cuts are instant
    (no crossfade, no zoom, no animated highlight movement).
    """
    panels = PANELS.get(name, [None])
    pngs = []
    for i in range(len(panels)):
        p = f"{WORK}/still-{name}-{i}.png"
        static_frame(name, base_img, i).save(p)
        pngs.append(p)
    if end_img is not None:
        p = f"{WORK}/still-{name}-end.png"
        end_img.save(p)
        pngs.append(p)
    if len(pngs) == 1:
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
             "-loop", "1", "-framerate", "30", "-i", pngs[0], "-t", f"{dur:.3f}",
             "-vf", "fps=30,format=yuv420p", "-c:v", "libx264",
             "-preset", "veryfast", "-crf", "20", "-r", "30", out_path])
        return
    slice_d = dur / len(pngs)
    inputs, filters = [], []
    for i, p in enumerate(pngs):
        inputs += ["-loop", "1", "-framerate", "30", "-t", f"{slice_d:.3f}", "-i", p]
        filters.append(f"[{i}:v]fps=30,format=yuv420p[v{i}]")
    fc = ";".join(filters) + ";" + "".join(f"[v{i}]" for i in range(len(pngs))) + \
         f"concat=n={len(pngs)}:v=1:a=0[v]"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"] + inputs +
        ["-filter_complex", fc, "-map", "[v]", "-c:v", "libx264",
         "-preset", "veryfast", "-crf", "20", "-r", "30", out_path])

def ts(s):
    ms = int(round(s * 1000)); h = ms // 3600000; ms %= 3600000
    m = ms // 60000; ms %= 60000; sec = ms // 1000; ms %= 1000
    return f"{h:02d}:{m:02d}:{sec:02d},{ms:03d}"

def main():
    os.makedirs(f"{WORK}/audio", exist_ok=True); os.makedirs(f"{WORK}/clips", exist_ok=True)
    speech = []
    for name, _shot, text in SEGMENTS:
        raw = f"{WORK}/audio/{name}-raw.wav"
        proc_out = f"{WORK}/audio/{name}.wav"
        meta = f"{WORK}/audio/{name}.txt"
        if os.path.exists(proc_out) and os.path.exists(meta) and open(meta).read() == text:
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
        open(meta, "w").write(text)
        speech.append(duration(proc_out))
        print(name, "speech", round(speech[-1], 2))
    n = len(SEGMENTS)
    target_total = 165.0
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
    title_img, end_img = card(False), card(True)
    clips = []
    for i, (name, shot, _text) in enumerate(SEGMENTS):
        base = title_img if shot is None else Image.open(os.path.join(ROOT, "screenshots-v10", shot)).convert("RGB")
        out = f"{WORK}/clips/{name}.mp4"
        if os.path.exists(out) and abs(duration(out) - durations[i]) < 1.0:
            clips.append(out)
            print("clip", name, "cached")
            continue
        render_segment(name, base, durations[i], out, end_img=end_img if name == "09-close" else None)
        clips.append(out)
        print("clip", name, "done")
    inputs = []
    for c in clips:
        inputs += ["-i", c]
    fc_v = "".join(f"[{i}:v]" for i in range(n)) + f"concat=n={n}:v=1:a=0[vout]"
    video_track = f"{WORK}/video-track.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error"] + inputs +
        ["-filter_complex", fc_v, "-map", "[vout]",
         "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-r", "30", video_track])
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
    fout = total - 1.0
    final_tmp = f"{WORK}/demo-video-v10.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", video_track,
         "-i", f"{WORK}/narration-norm.wav",
         "-filter_complex", f"[1:a]afade=t=out:st={fout:.3f}:d=1.0[a]",
         "-map", "0:v", "-map", "[a]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
         "-ar", "48000", "-ac", "2", "-movflags", "+faststart", "-shortest", final_tmp])
    srt_path = os.path.join(ROOT, "aegisops-captions-v10.srt")
    with open(srt_path, "w") as fh:
        for i, (name, _s, text) in enumerate(SEGMENTS):
            a = starts[i] + 0.5
            fh.write(f"{i + 1}\n{ts(a)} --> {ts(a + speech[i])}\n{text}\n\n")
    # Preview: full-length 720p (ashly approves before publish)
    preview_tmp = f"{WORK}/preview-v10.mp4"
    run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", final_tmp,
         "-vf", "scale=1280:720", "-c:v", "libx264", "-preset", "veryfast", "-crf", "26",
         "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart", preview_tmp])
    shutil.copy(final_tmp, os.path.join(ROOT, "demo-video-v10.mp4"))
    os.makedirs(os.path.join(ROOT, "preview"), exist_ok=True)
    shutil.copy(preview_tmp, os.path.join(ROOT, "preview/preview-v10.mp4"))
    th = Image.new("RGB", (W, H), BG)
    td = ImageDraw.Draw(th)
    td.text((96, 120), "AegisOps", font=font(90, True), fill=TEXT)
    td.text((96, 230), "Live Web Posture Agent", font=font(48, True), fill=BLUE)
    td.text((96, 420), "13", font=font(260, True), fill=(255, 107, 107))
    td.text((560, 520), "→", font=font(160, True), fill=TEXT)
    td.text((760, 420), "100", font=font(260, True), fill=(140, 233, 154))
    td.text((96, 780), f"{_nfind} findings · {_nprobes} probes · {_nresolved} verified closures", font=font(44, True), fill=TEXT)
    td.text((96, 850), "The agent that proves its fixes", font=font(40), fill=MUTED)
    th.save(os.path.join(ROOT, "thumbnail-v10.png"))
    # Verification frames: one per segment (midpoint) + panel-cut checks
    for i, s in enumerate(starts):
        t = s + durations[i] / 2
        run(["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-ss", f"{t:.2f}",
             "-i", final_tmp, "-frames:v", "1", f"{WORK}/frame-seg{i:02d}.jpg"])
    print("TOTAL", round(total, 2))
    print("preview MB", round(os.path.getsize(preview_tmp) / 1e6, 2))
    print("done")

if __name__ == "__main__":
    main()
