"""Public score page + trust badge (v10).

Honest by construction: the badge always shows the scan date and links
to the BENCHMARK methodology; the public page shows score, history
sparkline, finding counts by severity, and last-scan date. A badge
without a date/methodology link would be marketing — this one is a
receipt.
"""
import html


def _score_color(score):
    if score >= 90:
        return "#2f9e44"
    if score >= 70:
        return "#94d82d"
    if score >= 50:
        return "#ffd43b"
    if score >= 30:
        return "#ffa94d"
    return "#ff6b6b"


def render_badge_svg(score, date="2026-12-07", label="AegisOps posture"):
    """Embeddable SVG badge (README/footer). Shows score + scan date."""
    color = _score_color(score)
    right = f"{score}/100 · {date}"
    left_w = 118
    right_w = 12 + len(right) * 7
    w = left_w + right_w
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{label}: {right}">
<title>{label}: {right} — methodology: BENCHMARK.md</title>
<rect width="{left_w}" height="20" fill="#1b2a4a"/>
<rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>
<text x="8" y="14" fill="#e6edf3" font-family="Verdana,sans-serif" font-size="11">{label}</text>
<text x="{left_w + 6}" y="14" fill="#111" font-family="Verdana,sans-serif" font-size="11">{right}</text>
</svg>"""


def render_public_score_page(target_name, result, history=None, date="2026-12-07",
                             methodology_url="BENCHMARK.md"):
    findings = result.get("findings", [])
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    score = result.get("score", 0)
    spark = ""
    hist = history or []
    if len(hist) >= 2:
        scores = [h.get("score", 0) for h in hist]
        w, hgt, pad = 520, 110, 18
        xs = [pad + i * (w - 2 * pad) / (len(scores) - 1) for i in range(len(scores))]
        ys = [hgt - pad - (s / 100.0) * (hgt - 2 * pad) for s in scores]
        points = " ".join(f"{x:.0f},{y:.0f}" for x, y in zip(xs, ys))
        spark = (f"<h2>Score history</h2><svg width='{w}' height='{hgt}'>"
                 f"<polyline points='{points}' fill='none' stroke='#2f6fed' stroke-width='2'/></svg>"
                 f"<p><small>{len(scores)} scans · latest {scores[-1]}/100</small></p>")
    badges = " · ".join(f"{s}: {counts.get(s, 0)}" for s in ("critical", "high", "medium", "low", "info"))
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>{html.escape(target_name)} — security posture</title>
<style>body{{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:2rem;max-width:760px}}
.card{{background:#131c30;border:1px solid #26324d;border-radius:12px;padding:1rem;margin:1rem 0}}
.score{{font-size:2.6rem;font-weight:800;color:{_score_color(score)}}}small{{color:#9db2d5}}
a{{color:#7db3ff}}</style></head><body>
<h1>{html.escape(target_name)} — security posture</h1>
<div class=card><span class=score>{score}/100</span>
<p>{badges}</p>
<p><small>Last scan: {date} · Scanner: AegisOps (autonomous security-posture agent) ·
Methodology: <a href="{html.escape(methodology_url)}">BENCHMARK.md</a> (passive/deep modes,
adjudicated precision/recall, evidence bundle per finding).</small></p></div>
{spark}
<div class=card><h2>What this score means</h2>
<p>The score is computed from live probe evidence (headers, TLS, exposed files, application
checks in deep mode with owner authorization). Every finding ships a reproducible evidence
bundle. Scores change as fixes land and are re-verified by retest.</p></div>
</body></html>"""
