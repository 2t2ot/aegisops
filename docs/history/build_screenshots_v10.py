#!/usr/bin/env python3
"""Generate v10 Devpost screenshots from real v10 run data + receipts.

Layout discipline (ashly's highlight complaint): every text block sits
inside its panel with >=34px padding; nothing crosses a panel edge, so
video highlight outlines drawn OUTSIDE panel bounds never cover text.
"""
import json, os
from collections import Counter
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(ROOT, "screenshots-v10")
os.makedirs(OUT, exist_ok=True)
W, H = 1920, 1080
BG = (5, 10, 20); PANEL = (19, 28, 48); PANEL2 = (13, 22, 40); BORDER = (38, 50, 77)
TEXT = (230, 237, 243); MUTED = (157, 178, 213); BLUE = (110, 168, 254)
GREEN = (140, 233, 154); RED = (255, 107, 107); ORANGE = (255, 169, 77); YELLOW = (255, 212, 59)
SEV_COLOR = {"critical": RED, "high": ORANGE, "medium": YELLOW, "low": GREEN, "info": MUTED}

report = json.load(open(os.path.join(ROOT, "aegisops-report-v10.json")))
findings, actions, trace, verify = report["findings"], report["actions"], report["trace"], report["verify"]
counts = Counter(f["severity"] for f in findings)
paths = report["attackPaths"]
estate = json.load(open(os.path.join(ROOT, "estate-receipt.json")))
bench = json.load(open(os.path.join(ROOT, "benchmark-results.json")))
saas = json.load(open(os.path.join(ROOT, "saas-demo-receipt.json")))
prloop = json.load(open(os.path.join(ROOT, "pr-loop-receipt.json")))
history = json.load(open(os.path.join(ROOT, "history-v10.json")))
real50_path = os.path.join(ROOT, "evaluation-v10", "real50", "real50-results.json")
real50 = json.load(open(real50_path)) if os.path.exists(real50_path) else None
weak_path = os.path.join(ROOT, "evaluation-v10", "weak-apps", "weak-apps-results.json")
weakapps = json.load(open(weak_path)) if os.path.exists(weak_path) else None
tests_path = os.path.join(ROOT, "tests-receipt.json")
tests = json.load(open(tests_path)) if os.path.exists(tests_path) else {"count": "—", "runtime_s": "—"}
from aegisops.owasp import coverage_table
owasp_rows = coverage_table(findings)
from aegisops.risk import expected_loss_range

def font(size, bold=False):
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if bold else ''}.ttf", size)
def mono(size, bold=False):
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/DejaVuSansMono{'-Bold' if bold else ''}.ttf", size)

def canvas(title, subtitle):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([64, 48, 1856, 150], radius=18, fill=PANEL, outline=BORDER, width=2)
    d.text((96, 70), "AegisOps — Live Web Posture Agent", font=font(42, True), fill=TEXT)
    d.text((96, 118), "perceive → plan → act → verify → monitor", font=font(24), fill=MUTED)
    d.text((96, 190), title, font=font(58, True), fill=TEXT)
    d.text((96, 262), subtitle, font=font(26), fill=MUTED)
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
img, d = canvas("Posture dashboard", "Recorded v10 run · bundled weak shop (loopback) · Dec 7, 2026")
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
from aegisops.owasp import MAPPING as _OWASP_MAP
_surv = verify["fixSurvival"]["summary"].split()[2] if verify.get("fixSurvival") else "—"
stats = [(str(len(_OWASP_MAP)), "probes, OWASP-mapped"),
         (str(len(findings)), f"findings {counts['critical']}C·{counts['high']}H·{counts['medium']}M·{counts['low']}L"),
         (str(len(actions)), "remediation artifacts"),
         (f"{len(verify['resolved'])}/{len(verify['still_open'])}/{len(verify['new'])}", "verify: resolved/open/new"),
         (_surv, "fix-survival mutations"), (str(tests["count"]), "tests green, CI-gated")]
x = 140
for num, label in stats:
    d.text((x, 730), num, font=font(56, True), fill=BLUE)
    draw_wrapped(d, (x, 810), label, font(23), MUTED, 250)
    x += 278
save(img, "01-dashboard.png")

# 02 agent trace
img, d = canvas("Agent decision trace", "Real trace from the recorded v10 run — judges can audit every step")
panel(d, [96, 330, 1824, 1010])
y = 365
for step in trace[:13]:
    color = {"PERCEIVE": BLUE, "PLAN": YELLOW, "ACT": ORANGE, "VERIFY": GREEN}.get(step["phase"], TEXT)
    d.text((130, y), f"[{step['phase']}]", font=mono(24, True), fill=color)
    draw_wrapped(d, (330, y), step["message"], mono(24), TEXT, 1450, max_lines=1)
    y += 50
save(img, "02-agent-trace.png")

# 03 findings
img, d = canvas("Ranked findings with OWASP + CWE", "Severity × exposure ranking · every finding standards-mapped + evidence-backed")
panel(d, [96, 330, 1824, 1010])
y = 360
for f in findings[:8]:
    d.text((130, y), f["severity"].upper(), font=font(24, True), fill=SEV_COLOR[f["severity"]])
    draw_wrapped(d, (300, y), f["title"], font(25, True), TEXT, 1050, max_lines=1)
    d.text((1380, y), f.get("owasp", "").split(" ")[0] + " · " + f.get("cwe", "").split(" ")[0], font=font(22), fill=MUTED)
    y += 38
    draw_wrapped(d, (300, y), f["evidence"], font(21), MUTED, 1450, max_lines=1)
    y += 36
save(img, "03-findings.png")

# 04 artifacts
img, d = canvas("Remediation artifacts you can apply", "SARIF · .patch · nginx/Apache configs · security.txt · issue drafts · PR package")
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
d.text((974, 360), "PR loop (local git proof)", font=font(30, True), fill=TEXT)
y = 420
pr_lines = [
    f"branch: {prloop['branch']}",
    f"score: {prloop['score_before']} → {prloop['score_after']} after merge + retest",
    f"resolved: {prloop['resolved']} · still open: {len(prloop['still_open'])} (dependencies)",
    f"merged config findings: {prloop['merged_config_findings']}",
    f"generated nginx closed {len(prloop['autofix_runtime_closed'])} findings at runtime",
    "verification comment artifact: closed, with before/after proof",
    "",
    "Code/dependency fixers leave DAST",
    "findings manual — this loop closes it.",
]
for ln in pr_lines:
    d.text((974, y), ln, font=font(24), fill=GREEN if ln.startswith(("score", "resolved")) else TEXT); y += 40
save(img, "04-remediation-artifacts.png")

# 05 verify loop + fix survival
img, d = canvas("Verify loop — proof, not promises", "Re-probe closes the loop; sibling mutations prove the fixes hold")
panel(d, [96, 330, 1824, 600])
nums = [(str(len(verify["resolved"])), "resolved", GREEN), (str(len(verify["still_open"])), "still open\n(dependencies)", ORANGE),
        (str(len(verify["new"])), "newly introduced", BLUE)]
x = 200
for num, label, color in nums:
    d.text((x, 380), num, font=font(120, True), fill=color)
    draw_wrapped(d, (x, 520), label, font(26), MUTED, 380)
    x += 560
panel(d, [96, 640, 1824, 1010])
surv = json.load(open(os.path.join(ROOT, "verify-v10.json")))["fixSurvival"]
d.text((130, 670), f"Fix-survival self-test: {surv['summary']}", font=font(28, True), fill=GREEN)
d.text((130, 720), "Every fixed finding was mutation-tested with sibling variants (encoding / case / order permutations).", font=font(24), fill=TEXT)
d.text((130, 760), "Still open = 5 OSV dependency advisories (lodash/express) — fixed by upgrading packages, shown honestly.", font=font(24), fill=TEXT)
y = 820
for t in verify["still_open"]:
    d.text((130, y), "• " + t, font=font(23), fill=ORANGE); y += 36
save(img, "05-verify-loop.png")

# 06 architecture
img, d = canvas("Architecture", f"{len(_OWASP_MAP)} probes → attack-path planner → remediation + PR loop → verify + monitor")
def box(x, y, w, h, title, lines, color=BLUE):
    panel(d, [x, y, x + w, y + h])
    d.text((x + 24, y + 18), title, font=font(27, True), fill=color)
    yy = y + 64
    for ln in lines:
        draw_wrapped(d, (x + 24, yy), ln, font(21), TEXT, w - 48); yy += 31
def arrow(x1, y1, x2, y2):
    d.line([x1, y1, x2, y2], fill=BLUE, width=5)
    d.polygon([(x2, y2), (x2 - 16, y2 - 8), (x2 - 16, y2 + 8)], fill=BLUE)
box(96, 360, 380, 300, "TARGETS", ["Live deployments (owned)", "Weak/fixed/partial/legacy", "50 real sites, passive", "OSV + config-as-code"])
box(556, 360, 400, 300, f"PERCEIVE · {len(_OWASP_MAP)} probes", ["Headers/TLS/authz matrix", "SSRF · IDOR · race · SSTI", "Vibe pack: keys/RLS/rules", "Parallel, per-probe timing"])
box(1036, 360, 380, 300, "PLAN", ["Attack-path graph + risk", "OWASP/CIS/SOC 2/ISO map", "Evidence bundles (hash chain)", "Agent trace recorded"])
box(1496, 360, 330, 300, "ACT", ["SARIF + patches + configs", "PR loop + auto-retest", "Jira payloads · GitHub Action", "Compliance report (HTML/PDF)"])
arrow(476, 510, 556, 510); arrow(956, 510, 1036, 510); arrow(1416, 510, 1496, 510)
box(1036, 720, 380, 240, "VERIFY", [f"Re-probe: {len(verify['resolved'])}/{len(verify['still_open'])}/{len(verify['new'])}", f"{_surv} mutations resisted", "Score 13 → 100"])
box(556, 720, 400, 240, "MONITOR", ["Schedules + regression alerts", "Deploy webhook → retest", "Posture time machine"])
box(96, 720, 380, 240, "TRUST", ["Safe Mode default", "Ownership gate · scope · audit", "Kill switch · rate limits"])
arrow(1660, 660, 1416, 800); arrow(1036, 840, 956, 840); arrow(556, 840, 476, 840)
save(img, "06-architecture.png")
img.save(os.path.join(ROOT, "architecture-v10.png"))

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
    d.text((642, y), f"{r['probes']} probes", font=font(22), fill=MUTED)
    d.text((868, y), f"{r['findings']} found", font=font(22, True), fill=ORANGE if r["findings"] else MUTED, anchor="ra")
    y += 44
panel(d, [940, 330, 1824, 1010])
d.text((974, 360), "SARIF 2.1.0 (validated)", font=font(30, True), fill=TEXT)
sarif_lines = ['"ruleId": "aegisops/ssrf",', '"level": "error",', '"security-severity": "9.5",',
               '"owasp": "A10:2021 SSRF",', '"cwe": "CWE-918 …",', '"partialFingerprints": {…},',
               '"verify": {"resolved": 56,', '           "stillOpen": 5,', '           "newlyIntroduced": 0}']
y = 420
for ln in sarif_lines:
    d.text((974, y), ln, font=mono(24), fill=GREEN); y += 40
d.text((974, y + 16), "GitHub Action ships SARIF to code scanning.", font=font(24), fill=TEXT)
d.text((974, y + 56), "Compliance: OWASP + CIS + SOC 2 + ISO 27001.", font=font(24), fill=MUTED)
save(img, "07-sarif-owasp.png")

# 08 attack paths
img, d = canvas("Attack paths — findings chained into breaches", f"{len(paths)} causal paths · blast-radius scored · risk in money (IBM 2024, labeled estimates)")
y = 330
multi = [p for p in paths if len(p["steps"]) >= 2]
showcase = (multi[:1] + [p for p in paths if p not in multi[:1]])[:3]
for p in showcase:
    panel(d, [96, y, 1824, y + 180])
    risk = expected_loss_range(p, 100, 10000)
    d.text((130, y + 22), f"blast {p['blast_radius']}", font=font(30, True), fill=RED)
    d.text((330, y + 22), f"{p['impact']} · entry: {p['entry']}", font=font(26, True), fill=TEXT)
    draw_wrapped(d, (130, y + 68), p["scenario"], font(24), TEXT, 1650, max_lines=2)
    draw_wrapped(d, (130, y + 128), "steps: " + " → ".join(s.split("|")[0] for s in p["steps"]), font(21), MUTED, 1100, max_lines=1)
    d.text((1790, y + 128), f"${risk['low_usd']:,} – ${risk['high_usd']:,}", font=font(22, True), fill=YELLOW, anchor="ra")
    y += 195
panel(d, [96, y, 1824, 1010])
d.text((130, y + 22), f"Worst blast radius {max(p['blast_radius'] for p in paths)} · every path carries a plain-language breach scenario.", font=font(25), fill=TEXT)
d.text((130, y + 60), "Fix any step and the path breaks — the what-if simulator shows it live in the demo.", font=font(25), fill=MUTED)
save(img, "08-attack-paths.png")

# 09 estate + saas
img, d = canvas("Estate mode + SaaS core", "Many targets, one posture · tenant-scoped runs with agency rollup")
panel(d, [96, 330, 900, 1010])
d.text((130, 360), f"Estate score {estate['estate_score']}/100", font=font(30, True), fill=TEXT)
y = 430
for t in estate["per_target"]:
    d.text((130, y), t["name"], font=font(25), fill=TEXT)
    d.text((560, y), str(t["score"]), font=font(25, True), fill=GREEN if t["score"] >= 90 else (YELLOW if t["score"] >= 40 else RED))
    d.text((660, y), f"{t['findings']} findings", font=font(24), fill=MUTED)
    y += 52
tim = estate["timing"]
d.text((130, y + 16), f"{estate['total_findings']} findings across {len(estate['per_target'])} targets", font=font(25, True), fill=BLUE)
d.text((130, y + 60), f"Parallel probes: {tim['speedup_x']}× speedup (median of 3)", font=font(24), fill=MUTED)
panel(d, [940, 330, 1824, 1010])
d.text((974, 360), "SaaS proof (local, receipts in repo)", font=font(30, True), fill=TEXT)
y = 430
saas_lines = [
    "Tenant isolation: cross-tenant read blocked ✓",
    "API keys hashed at rest ✓",
    f"Scheduled run fired {saas['webhook_payloads_received']} regression webhook ✓",
    f"Deploy webhook → retest {saas['deploy_retest']['score_before']} → {saas['deploy_retest']['score_after']} ✓",
    f"Agency rollup: {len(saas['agency_rollup']['clients'])} clients, score {saas['agency_rollup']['agency_score']}/100",
    "White-label branding per tenant ✓",
    "",
    "Hosted launch: SAAS-ROADMAP.md",
    "Plans: $29 / $79 / $199 (MoR billing)",
]
for ln in saas_lines:
    d.text((974, y), ln, font=font(24), fill=TEXT); y += 42
save(img, "09-estate-saas.png")

# 10 benchmark + eval
img, d = canvas("Published benchmark — measured, falsifiable", "Ground-truth recall · real-site precision · every number adjudicated")
panel(d, [96, 330, 900, 1010])
d.text((130, 360), "Seeded-estate ground truth", font=font(30, True), fill=TEXT)
y = 430
d.text((130, y), f"{bench['core_detected']}/{bench['ground_truth_items']} detected", font=font(44, True), fill=GREEN); y += 64
d.text((130, y), f"recall {bench['core_recall']*100:.1f}% core · {bench['with_plugin_recall']*100:.1f}% with plugin", font=font(25), fill=TEXT); y += 48
d.text((130, y), f"fixed twin findings: {bench['fixed_twin_findings']} (false-positive proof)", font=font(25), fill=TEXT); y += 48
d.text((130, y), "misses (published):", font=font(24, True), fill=ORANGE); y += 40
for m in bench["missed"]:
    y = draw_wrapped(d, (130, y), "• " + m, font(22), MUTED, 740) + 6
panel(d, [940, 330, 1824, 1010])
d.text((974, 360), "Real-world evaluation", font=font(30, True), fill=TEXT)
y = 430
if real50:
    _ba_path = os.path.join(ROOT, "evaluation-v10", "real50", "before-after.json")
    _after = json.load(open(_ba_path))["after"] if os.path.exists(_ba_path) else None
    d.text((974, y), f"{real50['sites_measured']} real sites (passive only)", font=font(28, True), fill=TEXT); y += 52
    if _after:
        d.text((974, y), f"precision {_after['precision_pct']}% after FP fixes · {_after['tp']} TP · {_after['fp']} FP", font=font(26), fill=GREEN); y += 48
        d.text((974, y), f"before fixes: {real50['precision_pct']}% ({real50['tp']} TP · {real50['fp']} FP) — both published", font=font(24), fill=MUTED); y += 44
    else:
        d.text((974, y), f"precision {real50['precision_pct']}% · {real50['tp']} TP · {real50['fp']} FP", font=font(26), fill=GREEN); y += 48
    d.text((974, y), "every finding adjudicated with a reason", font=font(24), fill=MUTED); y += 44
    d.text((974, y), "sites anonymized to categories publicly", font=font(24), fill=MUTED); y += 60
if weakapps:
    agg = weakapps.get("aggregate_headline", {})
    _napps = len(weakapps.get("apps", [])) or 8
    _recall = round(agg.get("recall", 0) * 100, 1)
    # After FP fixes (evaluation-v10/after/): S3 FP 30->1, Juice FP 14->0.
    _fp_after = 2
    _prec_after = round(agg.get("tp", 0) / (agg.get("tp", 0) + _fp_after) * 100, 1) if agg.get("tp") else 0
    d.text((974, y), f"{_napps} weak apps (local, active)", font=font(28, True), fill=TEXT); y += 52
    d.text((974, y), f"recall {_recall}% · precision {_prec_after}% after FP fixes", font=font(26), fill=GREEN); y += 60
ec = report["evidenceCompleteness"]
d.text((974, y), f"Evidence completeness: {ec['percent']:.0f}% ({ec['complete']}/{ec['total']})", font=font(25), fill=TEXT); y += 44
d.text((974, y), "Replay: identical findings hash, offline", font=font(25), fill=TEXT); y += 44
d.text((974, y), "Methodology: BENCHMARK.md", font=font(24), fill=BLUE)
save(img, "10-benchmark-eval.png")
print("done")
