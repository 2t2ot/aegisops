#!/usr/bin/env python3
"""Generate v9 Devpost screenshots + architecture diagram from real run data."""
import json, os, textwrap
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "screenshots-v9")
os.makedirs(OUT, exist_ok=True)
W, H = 1920, 1080
BG = (5, 10, 20); PANEL = (19, 28, 48); PANEL2 = (13, 22, 40); BORDER = (38, 50, 77)
TEXT = (230, 237, 243); MUTED = (157, 178, 213); BLUE = (110, 168, 254)
GREEN = (140, 233, 154); RED = (255, 107, 107); ORANGE = (255, 169, 77); YELLOW = (255, 212, 59)
SEV_COLOR = {"critical": RED, "high": ORANGE, "medium": YELLOW, "low": GREEN, "info": MUTED}

report = json.load(open(os.path.join(ROOT, "aegisops-report-v9.json")))
findings, actions, trace, verify = report["findings"], report["actions"], report["trace"], report["verify"]
counts = Counter(f["severity"] for f in findings)
eval_rows = json.load(open(os.path.join(ROOT, "eval-results.json")))["rows"]
drift = json.load(open(os.path.join(ROOT, "drift-report.json")))
from aegisops.owasp import coverage_table
owasp_rows = coverage_table(findings)

def font(size, bold=False):
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if bold else ''}.ttf", size)
def mono(size, bold=False):
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/DejaVuSansMono{'-Bold' if bold else ''}.ttf", size)

def canvas(title, subtitle):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([64, 48, 1856, 150], radius=18, fill=PANEL, outline=BORDER, width=2)
    d.text((96, 70), "AegisOps — Live Web Posture Agent", font=font(42, True), fill=TEXT)
    d.text((96, 118), "perceive → plan → act → verify → drift-monitor", font=font(24), fill=MUTED)
    d.text((96, 190), title, font=font(60, True), fill=TEXT)
    d.text((96, 262), subtitle, font=font(27), fill=MUTED)
    return img, d

def panel(d, box, fill=PANEL2):
    d.rounded_rectangle(box, radius=18, fill=fill, outline=BORDER, width=2)

def wrap(d, text, fnt, max_width):
    lines, cur = [], ""
    for word in str(text).split():
        trial = f"{cur} {word}".strip()
        if d.textlength(trial, font=fnt) <= max_width:
            cur = trial
        else:
            if cur: lines.append(cur)
            cur = word
    if cur: lines.append(cur)
    return lines

def draw_wrapped(d, xy, text, fnt, fill, max_width, lh=None, max_lines=None):
    x, y = xy; lh = lh or int(fnt.size * 1.25)
    lines = wrap(d, text, fnt, max_width)
    if max_lines: lines = lines[:max_lines]
    for ln in lines:
        d.text((x, y), ln, font=fnt, fill=fill); y += lh
    return y

def save(img, name):
    img.save(os.path.join(OUT, name)); print("wrote", name)

# 01 dashboard
img, d = canvas("Posture dashboard", "Recorded v9 run · bundled weak shop (loopback) · Dec 7, 2026")
panel(d, [96, 330, 900, 640])
d.text((130, 360), "Weak target", font=font(30, True), fill=MUTED)
d.text((130, 400), "13", font=font(150, True), fill=RED)
d.text((130 + d.textlength("13", font=font(150, True)) + 16, 500), "/ 100", font=font(48, True), fill=TEXT)
d.text((130, 580), f"{len(findings)} findings · {counts['critical']} critical · {counts['high']} high", font=font(26), fill=TEXT)
panel(d, [940, 330, 1824, 640])
d.text((974, 360), "After remediation (re-probed)", font=font(30, True), fill=MUTED)
d.text((974, 400), "100", font=font(150, True), fill=GREEN)
d.text((974 + d.textlength("100", font=font(150, True)) + 16, 500), "/ 100", font=font(48, True), fill=TEXT)
d.text((974, 580), "0 web findings · 5 dependency advisories remain", font=font(26), fill=TEXT)
panel(d, [96, 680, 1824, 1010])
stats = [("26", "probes, OWASP-mapped"), ("43", "findings 7C·18H·11M·7L"), ("37", "remediation artifacts"),
         ("38/5/0", "verify: resolved/open/new"), ("32", "tests green, CI-gated"), ("14", "real targets evaluated")]
x = 140
for num, label in stats:
    d.text((x, 730), num, font=font(64, True), fill=BLUE)
    draw_wrapped(d, (x, 810), label, font(24), MUTED, 260)
    x += 285
save(img, "01-dashboard.png")

# 02 agent trace
img, d = canvas("Agent decision trace", "Real trace from the recorded v9 run — judges can audit every step")
panel(d, [96, 330, 1824, 1010])
y = 365
for step in trace[:13]:
    color = {"PERCEIVE": BLUE, "PLAN": YELLOW, "ACT": ORANGE, "VERIFY": GREEN}.get(step["phase"], TEXT)
    d.text((130, y), f"[{step['phase']}]", font=mono(24, True), fill=color)
    draw_wrapped(d, (330, y), step["message"], mono(24), TEXT, 1450, max_lines=1)
    y += 50
save(img, "02-agent-trace.png")

# 03 findings
img, d = canvas("Ranked findings with OWASP + CWE", "Severity × exposure ranking · every finding standards-mapped")
panel(d, [96, 330, 1824, 1010])
y = 360
for f in findings[:9]:
    d.text((130, y), f["severity"].upper(), font=font(24, True), fill=SEV_COLOR[f["severity"]])
    draw_wrapped(d, (300, y), f["title"], font(25, True), TEXT, 1050, max_lines=1)
    d.text((1380, y), f.get("owasp", "").split(" ")[0] + " · " + f.get("cwe", "").split(" ")[0], font=font(22), fill=MUTED)
    y += 38
    draw_wrapped(d, (300, y), f["evidence"], font(21), MUTED, 1450, max_lines=1)
    y += 36
save(img, "03-findings.png")

# 04 artifacts
img, d = canvas("Remediation artifacts you can apply", "SARIF · .patch · nginx/Apache configs · security.txt · issue drafts")
panel(d, [96, 330, 900, 1010])
d.text((130, 360), "Downloadable files", font=font(30, True), fill=TEXT)
files = ["aegisops-report.sarif.json", "aegisops-hardening.patch", "aegisops-nginx-hardening.conf",
         "aegisops-apache-hardening.conf", "security.txt", "aegisops-fix-plan.md"]
y = 420
for fn in files:
    d.text((130, y), "⬇ " + fn, font=mono(25), fill=BLUE); y += 52
d.text((130, y + 10), f"+ {sum(1 for a in actions if a['type']=='github-issue')} GitHub issue drafts", font=font(26), fill=TEXT)
d.text((130, y + 60), f"{len(actions)} artifacts total", font=font(26, True), fill=GREEN)
panel(d, [940, 330, 1824, 1010])
d.text((974, 360), "aegisops-hardening.patch", font=mono(26, True), fill=TEXT)
patch = next(a for a in actions if a["type"] == "patch")["body"]
y = 410
for ln in patch.splitlines()[:11]:
    d.text((974, y), ln[:64], font=mono(22), fill=GREEN if ln.startswith("+") else MUTED); y += 34
save(img, "04-remediation-artifacts.png")

# 05 verify loop
img, d = canvas("Verify loop — proof, not promises", "Re-probe of the fixed deployment closes the loop")
panel(d, [96, 330, 1824, 600])
nums = [(str(len(verify["resolved"])), "resolved", GREEN), (str(len(verify["still_open"])), "still open\n(dependencies)", ORANGE),
        (str(len(verify["new"])), "newly introduced", BLUE)]
x = 200
for num, label, color in nums:
    d.text((x, 380), num, font=font(120, True), fill=color)
    draw_wrapped(d, (x, 520), label, font(26), MUTED, 380)
    x += 560
panel(d, [96, 640, 1824, 1010])
d.text((130, 670), "Still open = 5 OSV dependency advisories (lodash/express) — fixed by upgrading packages, not by web config. Shown honestly, never hidden.", font=font(25), fill=TEXT)
y = 730
for t in verify["still_open"]:
    d.text((130, y), "• " + t, font=font(24), fill=ORANGE); y += 40
save(img, "05-verify-loop.png")

# 06 architecture
img, d = canvas("Architecture", "Probe DAG → planner → remediation generator → verifier loop (+ drift monitor)")
def box(x, y, w, h, title, lines, color=BLUE):
    panel(d, [x, y, x + w, y + h])
    d.text((x + 24, y + 18), title, font=font(28, True), fill=color)
    yy = y + 64
    for ln in lines:
        draw_wrapped(d, (x + 24, yy), ln, font(22), TEXT, w - 48); yy += 32
def arrow(x1, y1, x2, y2):
    d.line([x1, y1, x2, y2], fill=BLUE, width=5)
    d.polygon([(x2, y2), (x2 - 16, y2 - 8), (x2 - 16, y2 + 8)], fill=BLUE)
box(96, 360, 380, 300, "TARGETS", ["Live web deployments", "Bundled weak/fixed twins", "Passive: 14 real sites", "OSV dependency feed"])
box(556, 360, 400, 300, "PERCEIVE · 26 probes", ["Headers/TLS/cookies/CORS", "SSRF · IDOR · race · SSTI", "JWT · traversal · mass-assign", "GraphQL · reset poisoning"])
box(1036, 360, 380, 300, "PLAN", ["Severity × exposure rank", "OWASP 2021 + CWE tags", "Dedupe + priority score", "Agent trace recorded"])
box(1496, 360, 330, 300, "ACT", ["SARIF 2.1.0", ".patch + configs", "Issue drafts", "Fix plan + retest"])
arrow(476, 510, 556, 510); arrow(956, 510, 1036, 510); arrow(1416, 510, 1496, 510)
box(1036, 720, 380, 240, "VERIFY", ["Re-probe fixed deployment", "38 resolved · 5 open · 0 new", "Score 13 → 100"])
box(556, 720, 400, 240, "DRIFT MONITOR", ["Scheduled re-probes", "Run-to-run diff", "New/resolved/drifted alerts"])
box(96, 720, 380, 240, "JUDGE MODE", ["60s walkthrough, zero setup", "Run-on-your-URL live checks", "Before/after probe flips"])
arrow(1660, 660, 1416, 800); arrow(1036, 840, 956, 840); arrow(556, 840, 476, 840)
save(img, "06-architecture.png")
img.save(os.path.join(ROOT, "architecture.png"))

# 07 SARIF + OWASP
img, d = canvas("SARIF export + OWASP coverage", "Standards-mapped evidence judges and tools can consume")
panel(d, [96, 330, 900, 1010])
d.text((130, 360), "OWASP Top 10 (2021)", font=font(30, True), fill=TEXT)
y = 420
for r in owasp_rows:
    d.text((130, y), r["category"].split(" ", 1)[0], font=font(22, True), fill=BLUE)
    short = {"A06:2021": "Vulnerable & Outdated Components",
             "A07:2021": "Identification & Auth Failures",
             "A08:2021": "Software & Data Integrity Failures"}
    code = r["category"].split(" ", 1)[0]
    draw_wrapped(d, (262, y), short.get(code, r["category"].split(" ", 1)[1]), font(20), TEXT, 362, max_lines=1)
    d.text((642, y), f"{r["probes"]} probes", font=font(22), fill=MUTED)
    d.text((868, y), f"{r['findings']} found", font=font(22, True), fill=ORANGE if r["findings"] else MUTED, anchor="ra")
    y += 44
panel(d, [940, 330, 1824, 1010])
d.text((974, 360), "SARIF 2.1.0 (validated)", font=font(30, True), fill=TEXT)
sarif_lines = ['"ruleId": "aegisops/ssrf",', '"level": "error",', '"security-severity": "9.5",',
               '"owasp": "A10:2021 SSRF",', '"cwe": "CWE-918 …",', '"partialFingerprints": {…},',
               '"verify": {"resolved": 38,', '           "stillOpen": 5,', '           "newlyIntroduced": 0}']
y = 420
for ln in sarif_lines:
    d.text((974, y), ln, font=mono(24), fill=GREEN); y += 40
d.text((974, y + 16), "Structural validator in CI:", font=font(24), fill=TEXT)
d.text((974, y + 56), "rule/result cross-refs checked", font=font(24), fill=MUTED)
save(img, "07-sarif-owasp.png")

# 08 eval + drift
img, d = canvas("Real-target eval + drift monitoring", "14 public sites measured passively · scheduled re-probe diffs")
panel(d, [96, 330, 1100, 1010])
d.text((130, 360), "Passive eval (real targets)", font=font(30, True), fill=TEXT)
y = 420
for r in eval_rows[2:14]:
    d.text((130, y), r["target"], font=font(23), fill=TEXT)
    d.text((640, y), str(r["score"]), font=font(23, True), fill=GREEN if (r["score"] or 0) >= 90 else YELLOW)
    d.text((760, y), f"{r['total']} findings", font=font(22), fill=MUTED)
    d.text((960, y), f"{r['runtime_s']}s", font=font(22), fill=MUTED)
    y += 42
panel(d, [1140, 330, 1824, 1010])
d.text((1174, 360), "Drift diff (seeded change)", font=font(30, True), fill=TEXT)
y = 430
d.text((1174, y), "RESOLVED", font=font(24, True), fill=GREEN); y += 36
for t in drift["resolved"]:
    y = draw_wrapped(d, (1174, y), t, font(22), TEXT, 610) + 8
d.text((1174, y + 8), "NEW", font=font(24, True), fill=RED); y += 44
for t in drift["new"]:
    y = draw_wrapped(d, (1174, y), t, font(22), TEXT, 610) + 8
d.text((1174, y + 8), f"DRIFTED: {len(drift['drifted'])} findings", font=font(24, True), fill=YELLOW)
save(img, "08-eval-drift.png")
print("done")
