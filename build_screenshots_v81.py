#!/usr/bin/env python3
"""Generate v8.2 screenshots from the real aegisops-report-v8.json data.

Fixes vs build_screenshots_v8.py (ashly Dec 7 12:38 EET — frames/text
covering text): single-line texts are no longer silently truncated
mid-phrase by a 1-line wrap. Findings titles shrink-to-fit (25→19px);
other one-liners truncate with an ellipsis. Output: screenshots-v81/
(screenshots-v8 untouched).
"""
import json
import os
import textwrap
from collections import Counter

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("AEGISOPS_SCREENSHOT_OUT", os.path.join(ROOT, "screenshots-v81"))
os.makedirs(OUT, exist_ok=True)
W, H = 1920, 1080
BG = (5, 10, 20)
PANEL = (19, 28, 48)
PANEL2 = (13, 22, 40)
BORDER = (38, 50, 77)
TEXT = (230, 237, 243)
MUTED = (157, 178, 213)
BLUE = (110, 168, 254)
GREEN = (140, 233, 154)
RED = (255, 107, 107)
ORANGE = (255, 169, 77)
YELLOW = (255, 212, 59)
SEV_COLOR = {"critical": RED, "high": ORANGE, "medium": YELLOW, "low": GREEN, "info": MUTED}

report = json.load(open(os.path.join(ROOT, "aegisops-report-v8.json")))
findings = report["findings"]
actions = report["actions"]
trace = report["trace"]
verify = report["verify"]
counts = Counter(f["severity"] for f in findings)
action_counts = Counter(a["type"] for a in actions)


def font(size, bold=False):
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/{name}", size)


def mono(size, bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/{name}", size)


def canvas(title, subtitle):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([64, 48, 1856, 150], radius=18, fill=PANEL, outline=BORDER, width=2)
    d.text((96, 70), "AegisOps — Autonomous Security Agent", font=font(42, True), fill=TEXT)
    d.text((96, 118), "perceive → plan → act → verify", font=font(24), fill=MUTED)
    d.text((96, 190), title, font=font(64, True), fill=TEXT)
    d.text((96, 262), subtitle, font=font(28), fill=MUTED)
    return img, d


def panel(d, box, fill=PANEL2):
    d.rounded_rectangle(box, radius=18, fill=fill, outline=BORDER, width=2)


def wrap(draw, text, fnt, max_width):
    words = str(text).split()
    lines, cur = [], ""
    for word in words:
        trial = f"{cur} {word}".strip()
        if draw.textlength(trial, font=fnt) <= max_width:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    return lines


def draw_wrapped(d, xy, text, fnt, fill, max_width, line_height=None, max_lines=None):
    x, y = xy
    lh = line_height or int(fnt.size * 1.25)
    lines = wrap(d, text, fnt, max_width)
    if max_lines:
        lines = lines[:max_lines]
    for line in lines:
        d.text((x, y), line, font=fnt, fill=fill)
        y += lh
    return y


def ellipsize(d, text, fnt, max_width):
    """Truncate with an ellipsis so a cut is visible, never mid-word silent."""
    text = str(text)
    if d.textlength(text, font=fnt) <= max_width:
        return text
    while text and d.textlength(text + "…", font=fnt) > max_width:
        text = text[:-1].rstrip()
    return text + "…"


def draw_fit(d, xy, text, fill, max_width, size=25, min_size=19, bold=True):
    """Single line that shrinks to fit instead of dropping wrapped words."""
    s = size
    while s > min_size and d.textlength(str(text), font=font(s, bold)) > max_width:
        s -= 1
    fnt = font(s, bold)
    d.text(xy, ellipsize(d, text, fnt, max_width), font=fnt, fill=fill)


def pill(d, x, y, text, color):
    fnt = font(24, True)
    w = int(d.textlength(text, font=fnt)) + 28
    d.rounded_rectangle([x, y, x + w, y + 42], radius=21, fill=(27, 38, 62), outline=color, width=2)
    d.text((x + 14, y + 7), text, font=fnt, fill=color)
    return x + w + 14


def save(img, name):
    path = os.path.join(OUT, name)
    img.save(path, optimize=True)
    print(path)


def dashboard():
    img, d = canvas("Dashboard", "Give the agent a URL. It does the rest — on its own.")
    panel(d, [96, 330, 1180, 450])
    d.rounded_rectangle([130, 365, 900, 420], radius=12, fill=(5, 10, 20), outline=BORDER, width=2)
    d.text((150, 380), "http://127.0.0.1:8765", font=mono(28), fill=TEXT)
    d.rounded_rectangle([925, 365, 1145, 420], radius=12, fill=(47, 111, 237))
    d.text((1035, 380), "Run agent", font=font(28, True), fill=(255, 255, 255), anchor="ma")
    d.text((130, 405), "", font=font(20), fill=MUTED)
    panel(d, [1210, 330, 1824, 450])
    d.text((1245, 355), "Posture score", font=font(28, True), fill=MUTED)
    d.text((1245, 390), f"{report['score']}/100", font=font(58, True), fill=RED)
    panel(d, [96, 480, 1824, 650])
    d.text((130, 505), "Run summary", font=font(34, True), fill=TEXT)
    x = 130
    for sev in ["critical", "high", "medium", "low"]:
        x = pill(d, x, 560, f"{sev.upper()} {counts[sev]}", SEV_COLOR[sev])
    d.text((130, 615), f"{len(findings)} findings · {len(actions)} remediation artifacts · {len(verify['resolved'])} resolved on verify", font=font(28), fill=MUTED)
    panel(d, [96, 680, 1824, 1010])
    d.text((130, 705), "Top priority findings", font=font(34, True), fill=TEXT)
    y = 760
    for f in findings[:4]:
        d.text((130, y), f["severity"].upper(), font=font(25, True), fill=SEV_COLOR[f["severity"]])
        draw_fit(d, (300, y), f["title"], TEXT, 1490, size=28, min_size=20)
        d.text((300, y + 36), f["target"], font=mono(22), fill=MUTED)
        y += 62
    save(img, "01-dashboard.png")


def agent_trace():
    img, d = canvas("Agent trace", "PERCEIVE → PLAN → ACT → VERIFY, live from the run")
    panel(d, [96, 330, 1824, 1010])
    y = 365
    phase_color = {"START": BLUE, "PERCEIVE": BLUE, "PLAN": YELLOW, "ACT": ORANGE, "DONE": RED, "VERIFY": GREEN}
    for t in trace:
        d.text((130, y), f"[{t['phase']}]", font=mono(27, True), fill=phase_color.get(t["phase"], BLUE))
        draw_wrapped(d, (330, y), t["message"], mono(27), TEXT, 1420, 34, 2)
        y += 50
    panel(d, [130, 930, 1790, 985], fill=(27, 38, 62))
    d.text((160, 945), f"Posture score: {report['score']}/100", font=font(30, True), fill=RED)
    save(img, "02-agent-trace.png")


def findings_screen():
    img, d = canvas("Findings ranked", "Severity × exposure × recurrence — evidence and fix on every row")
    x = 96
    for sev in ["critical", "high", "medium", "low"]:
        x = pill(d, x, 320, f"{sev.upper()} {counts[sev]}", SEV_COLOR[sev])
    panel(d, [96, 385, 1824, 1010])
    y = 410
    d.text((130, y), "SEV", font=font(22, True), fill=MUTED)
    d.text((300, y), "Finding", font=font(22, True), fill=MUTED)
    d.text((1240, y), "Priority", font=font(22, True), fill=MUTED)
    d.text((1420, y), "Check", font=font(22, True), fill=MUTED)
    y += 42
    for f in findings[:10]:
        d.line([130, y - 8, 1790, y - 8], fill=BORDER, width=1)
        d.text((130, y), f["severity"].upper(), font=font(23, True), fill=SEV_COLOR[f["severity"]])
        draw_fit(d, (300, y), f["title"], TEXT, 900, size=25, min_size=19)
        d.text((300, y + 28), f["target"], font=mono(19), fill=MUTED)
        d.text((1240, y), str(f.get("priority", "-")), font=mono(24), fill=TEXT)
        d.text((1420, y), f["check"], font=mono(22), fill=MUTED)
        y += 50
    d.text((130, 955), f"Showing top 10 of {len(findings)} findings", font=font(24), fill=MUTED)
    save(img, "03-findings.png")


def artifacts_screen():
    img, d = canvas(f"Remediation artifacts ({len(actions)})", "Drafted by the agent — a human approves, the agent does the legwork")
    panel(d, [96, 330, 900, 1010])
    d.text((130, 355), "Artifact inventory", font=font(34, True), fill=TEXT)
    y = 420
    labels = {
        "github-issue": "GitHub issue drafts",
        "header-snippet": "Header snippets",
        "nginx-snippet": "nginx hardening block",
        "apache-snippet": "Apache hardening block",
        "fix-plan": "Prioritized fix plan + retest",
    }
    for key in ["github-issue", "header-snippet", "nginx-snippet", "apache-snippet", "fix-plan"]:
        d.text((130, y), labels[key], font=font(28, True), fill=TEXT)
        d.text((820, y), str(action_counts.get(key, 0)), font=font(30, True), fill=BLUE, anchor="ra")
        y += 58
    y += 20
    d.text((130, y), "Issue drafts", font=font(30, True), fill=TEXT)
    y += 50
    for a in [x for x in actions if x["type"] == "github-issue"][:6]:
        d.text((130, y), ellipsize(d, a["title"].replace("[AegisOps] ", ""), font(23), 720), font=font(23), fill=MUTED)
        y += 38
    panel(d, [930, 330, 1824, 1010])
    d.text((965, 355), "Generated nginx hardening", font=font(34, True), fill=TEXT)
    nginx = next(a["body"] for a in actions if a["type"] == "nginx-snippet")
    y = 420
    for line in nginx.splitlines():
        y = draw_wrapped(d, (965, y), line, mono(18), GREEN, 800, 24, 2) + 8
    y += 18
    d.text((965, y), "Fix plan closes with exact retest commands.", font=font(27, True), fill=TEXT)
    d.text((965, y + 45), "python -m aegisops.agent http://127.0.0.1:8765", font=mono(22), fill=MUTED)
    save(img, "04-remediation-artifacts.png")


def osv_screen():
    img, d = canvas("Dependency audit", "Live OSV lookup — known-vulnerable packages become prioritized findings")
    deps = [f for f in findings if f["check"] == "dependencies"]
    panel(d, [96, 330, 1824, 1010])
    d.text((130, 355), f"{len(deps)} dependency findings", font=font(38, True), fill=TEXT)
    d.text((130, 405), "Packages checked: lodash 4.17.20 · express 4.17.1", font=font(27), fill=MUTED)
    y = 470
    for f in deps:
        panel(d, [130, y, 1790, y + 82], fill=(27, 38, 62))
        d.text((160, y + 15), f["severity"].upper(), font=font(25, True), fill=SEV_COLOR[f["severity"]])
        d.text((330, y + 12), f["title"], font=font(27, True), fill=TEXT)
        d.text((330, y + 48), f"{f['target']} · {f['fix']}", font=font(22), fill=MUTED)
        y += 98
    d.text((130, 965), "Severity is mapped from OSV CVSS data when available; fixed versions are included when OSV provides them.", font=font(23), fill=MUTED)
    save(img, "05-osv-audit.png")


def verify_screen():
    img, d = canvas("Verify loop", "After fixes, AegisOps re-checks what actually closed")
    panel(d, [96, 330, 1824, 560])
    d.text((130, 360), f"{len(verify['resolved'])} findings resolved · {len(verify['still_open'])} still open · {len(verify['new'])} newly introduced", font=font(42, True), fill=GREEN)
    d.text((130, 425), "Fixed target: secrets blocked at the edge, full security-header set applied.", font=font(28), fill=MUTED)
    d.text((130, 475), "Still open = OSV lookup unavailable in this build environment; re-run with network to populate dependency findings.", font=font(24), fill=ORANGE)
    panel(d, [96, 590, 930, 1010])
    d.text((130, 615), "Resolved sample", font=font(34, True), fill=TEXT)
    y = 675
    for title in verify["resolved"][:8]:
        d.text((130, y), ellipsize(d, "✓ " + title, font(24), 760), font=font(24), fill=GREEN)
        y += 40
    panel(d, [960, 590, 1824, 1010])
    d.text((995, 615), "Still open", font=font(34, True), fill=TEXT)
    y = 670
    for title in verify["still_open"]:
        draw_wrapped(d, (995, y), "• " + title, font(24), ORANGE, 790, 30, 2)
        y += 50
    d.text((995, 950), "Every v8 detector finding closed on the fixed target.", font=font(25, True), fill=TEXT)
    save(img, "06-verify-loop.png")


def architecture():
    img, d = canvas("Architecture", "A closed security loop with receipts at every step")
    boxes = [
        ("PERCEIVE", BLUE, ["HTTP/TLS probes", "Exposed-path checks", "Cookie + CORS analysis", "Reflection/redirect canaries", "OSV dependency lookup", "v8: SSRF · IDOR · cache · race · SSTI · sibling"]),
        ("PLAN", YELLOW, ["Deduplication", "Severity × exposure ranking", "Recurrence bonus", "Capped posture score", "Auditable decision trace"]),
        ("ACT", ORANGE, ["GitHub issue drafts", "Header snippets", "nginx + Apache blocks", "Prioritized fix plan", "Exact retest commands"]),
        ("VERIFY", GREEN, ["Re-perception", "Resolved vs still-open", "Regression detection", "Cross-deployment compare", "Closure evidence"]),
    ]
    x = 96
    for i, (title, color, items) in enumerate(boxes):
        panel(d, [x, 360, x + 390, 760])
        d.text((x + 195, 390), title, font=font(38, True), fill=color, anchor="ma")
        y = 455
        for item in items:
            lines = wrap(d, "• " + item, font(23), 330)[:2]
            draw_wrapped(d, (x + 30, y), "• " + item, font(23), TEXT, 330, 28, 2)
            y += 28 * len(lines) + 16
        if i < 3:
            d.text((x + 420, 535), "→", font=font(54, True), fill=BLUE, anchor="ma")
        x += 440
    panel(d, [96, 800, 1824, 1010])
    d.text((130, 830), f"Demo proof: {len(findings)} findings · {counts['critical']} criticals · {len(actions)} artifacts · {len(verify['resolved'])} resolved · {len(verify['new'])} regressions", font=font(34, True), fill=TEXT)
    d.text((130, 895), "Zero-dependency Python core · deterministic planner by default · optional LLM explanation layer", font=font(28), fill=MUTED)
    d.text((130, 945), "Outputs: JSON · Markdown · standalone HTML · dashboard /api/run · CI --fail-on gate", font=font(28), fill=MUTED)
    save(img, "07-architecture.png")


def v8_detectors():
    img, d = canvas("v8 detectors", "Seven new checks from Dec 7 research — each fires on the weak target, silent on the fixed one")
    rows = [
        ("SSRF guard fail-open", "critical", "internal canary read via /fetch (127.0.0.1 + localhost spellings)"),
        ("IDOR / BAC matrix", "critical", "orders 1001+1002 readable & writable unauthenticated, email PII"),
        ("Cache-key poisoning", "high", "X-Forwarded-Host reflected in public response, no Vary"),
        ("Spurious transitions", "high", "cancel-after-ship + double-pay accepted (expected 409)"),
        ("Race / idempotency", "high", "single-use coupon redeemed 4x concurrently"),
        ("Template injection", "high", "{{7*7}} evaluated to 49"),
        ("Incomplete-fix sibling", "high", "/admin guarded, /admin/ open; // redirect bypass"),
    ]
    y = 330
    for name, sev, ev in rows:
        panel(d, [96, y, 1824, y + 88])
        d.text((130, y + 14), name, font=font(30, True), fill=TEXT)
        d.text((130, y + 50), ev, font=font(23), fill=MUTED)
        pill(d, 1560, y + 22, sev.upper(), SEV_COLOR[sev])
        y += 100
    d.text((96, y + 6), "Fixed target: auth + ownership, state machine 409s, atomic redeem, fail-closed SSRF guard, escaped templates, canonical guards.", font=font(25), fill=GREEN)
    save(img, "08-v8-detectors.png")


if __name__ == "__main__":
    dashboard(); agent_trace(); findings_screen(); artifacts_screen(); osv_screen(); verify_screen(); architecture(); v8_detectors()
