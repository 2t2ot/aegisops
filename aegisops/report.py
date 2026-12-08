"""AegisOps report renderers: Markdown + standalone HTML (stdlib only).

v10: severity filter + printable view in HTML, attack-path graph (SVG),
compliance + threat-intel columns, estate rollup, probe timings, and
fix-survival results. Zero dependencies — inline CSS/JS only.
"""
import html

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

def _counts(findings):
    c = {s: 0 for s in SEV_ORDER}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c

def environment_summary(result):
    """Environment-labeled finding counts (v12).

    A run's headline count depends on its environment — most visibly
    OSV dependency data: with OSV reachable, each vulnerable package
    is a finding; without it, the run reports one 'OSV lookup
    unavailable' notice instead. Demo, README, and report must never
    appear to disagree, so every surface renders the same labeled
    arithmetic from this one function.

    Returns dict: total, bySource, osvAvailable, osvFindings,
    withoutOsvTotal, label (one human sentence)."""
    findings = result.get("findings", [])
    by_source = {}
    for f in findings:
        src = f.get("source", "runtime")
        by_source[src] = by_source.get(src, 0) + 1
    dep = [f for f in findings if f.get("check") == "dependencies"]
    osv_unavailable = any(f.get("title") == "OSV lookup unavailable" for f in dep)
    osv_findings = len([f for f in dep if f.get("title") != "OSV lookup unavailable"])
    total = len(findings)
    # Counterfactual: same run with OSV unreachable — dependency
    # advisories collapse into the single unavailable notice.
    without_osv = total - osv_findings + (0 if osv_unavailable or osv_findings == 0 else 1)
    if osv_unavailable:
        label = (f"{total} findings (OSV dependency data unavailable this run: "
                 f"dependency advisories are replaced by 1 'OSV lookup unavailable' notice)")
    elif osv_findings:
        label = (f"{total} findings with OSV dependency data "
                 f"({total - osv_findings} runtime/config + {osv_findings} dependency advisories); "
                 f"the same run without OSV reports {without_osv} "
                 f"({total - osv_findings} + 1 'OSV lookup unavailable' notice)")
    else:
        label = f"{total} findings (no dependency advisories in this run's environment)"
    return {"total": total, "bySource": by_source,
            "osvAvailable": not osv_unavailable,
            "osvFindings": osv_findings,
            "withoutOsvTotal": without_osv,
            "label": label}

def render_markdown(result):
    findings = result.get("findings", [])
    counts = _counts(findings)
    env = result.get("environment") or environment_summary(result)
    lines = [
        "# AegisOps Security Posture Report",
        "",
        f"**Posture score:** {result.get('score', 0)}/100",
        "",
        f"**Findings (environment-labeled):** {env['label']}",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for s in SEV_ORDER:
        lines.append(f"| {s} | {counts.get(s, 0)} |")
    estate = result.get("estate")
    if estate:
        lines += ["", "## Estate rollup", "",
                  f"**Estate score:** {estate['estateScore']}/100 "
                  f"({estate['formula']})", "",
                  "| Target | Score | Findings |", "|---|---:|---:|"]
        for url, row in estate["perTarget"].items():
            lines.append(f"| {url} | {row['score']} | {row['findings']} |")
    lines += ["", "## Agent trace", ""]
    for t in result.get("trace", []):
        lines.append(f"- `[{t['phase']}]` {t['message']}")
    lines += ["", f"## Findings ({len(findings)})", ""]
    for f in findings:
        kev = (f.get("kev") or {}).get("note", "")
        lines += [
            f"### [{f['severity'].upper()}] {f['title']}",
            "",
            f"- **Target:** `{f['target']}`",
            f"- **Check:** `{f['check']}` · **Priority:** {f.get('priority', '-')} · **Source:** {f.get('source', 'runtime')}",
            f"- **OWASP/CWE:** {f.get('owasp', '')} · {f.get('cwe', '')}",
            f"- **Compliance (supports evidence for):** {', '.join(f.get('cis', []))} · SOC 2 {', '.join(f.get('soc2', []))}",
            f"- **MITRE ATT&CK:** {f.get('attack', '')}",
        ]
        if kev:
            lines.append(f"- **Threat intel:** {kev}")
        lines += [
            f"- **Evidence:** {f['evidence']}",
            f"- **Why it matters:** {f['why']}",
            f"- **Fix:** {f['fix']}",
            "",
        ]
    paths = result.get("attackPaths") or []
    if paths:
        from .attackpath import render_paths_markdown
        lines.append(render_paths_markdown(paths))
    risk = result.get("risk")
    if risk and risk.get("paths"):
        from .risk import render_risk_markdown
        lines.append(render_risk_markdown(risk))
    from .compliance import render_compliance_markdown
    lines.append(render_compliance_markdown(findings))
    actions = result.get("actions", [])
    lines += [f"## Remediation artifacts ({len(actions)})", ""]
    for a in actions:
        lines += [f"### {a['type']}: {a['title']}", "", "```", a["body"], "```", ""]
    verify = result.get("verify")
    if verify:
        lines += ["## Verification loop", "",
                  f"- Resolved: {len(verify.get('resolved', []))}",
                  f"- Still open: {len(verify.get('still_open', []))}",
                  f"- Newly introduced: {len(verify.get('new', []))}", ""]
        survival = verify.get("fixSurvival")
        if survival:
            lines += [f"### Fix-survival self-test: {survival['summary']}", ""]
            for check, muts in sorted(survival["per_check"].items()):
                ok = sum(1 for m in muts if not m["breached"])
                lines.append(f"- {check}: {ok}/{len(muts)} mutations resisted")
            for b in survival["breached"]:
                lines.append(f"- ⚠️ BREACHED {b['check']}: {b['mutation']} ({b['detail']})")
            lines.append("")
    lines.append("_Generated autonomously by AegisOps. Re-run after fixes to verify closure._")
    return "\n".join(lines) + "\n"

def render_html(result):
    findings = result.get("findings", [])
    counts = _counts(findings)
    score = result.get("score", 0)
    rows = "".join(
        f"<tr data-sev='{f['severity']}' data-check='{html.escape(f['check'])}'>"
        f"<td class='sev-{f['severity']}'>{f['severity'].upper()}</td>"
        f"<td>{html.escape(f['title'])}<br><small>{html.escape(f['target'])}</small>"
        f"<br><small>{html.escape(f.get('owasp', ''))} · {html.escape(f.get('cwe', ''))}</small>"
        f"<br><small>{html.escape(', '.join(f.get('cis', [])))} · SOC 2 {html.escape(', '.join(f.get('soc2', [])))} · {html.escape(f.get('attack', ''))}</small></td>"
        f"<td>{html.escape(f['evidence'])}</td><td>{html.escape(f['fix'])}</td></tr>"
        for f in findings)
    trace = "".join(f"<li><code>[{t['phase']}]</code> {html.escape(t['message'])}</li>"
                    for t in result.get("trace", []))
    actions = "".join(
        f"<div class='card'><h3>{html.escape(a['type'])}: {html.escape(a['title'])}</h3>"
        f"<pre>{html.escape(a['body'])}</pre></div>" for a in result.get("actions", []))
    verify = result.get("verify") or {}
    verify_html = ""
    if verify:
        survival = verify.get("fixSurvival") or {}
        survival_html = ""
        if survival:
            survival_html = (f"<p><strong>Fix-survival self-test:</strong> {html.escape(survival['summary'])}"
                             + (f" · breached: {html.escape(', '.join(b['check'] + ':' + b['mutation'] for b in survival['breached']))}"
                                if survival.get("breached") else "")
                             + "</p>")
        verify_html = (f"<div class='card'><h2>Verification loop</h2>"
                       f"<p>Resolved: {len(verify.get('resolved', []))} · "
                       f"Still open: {len(verify.get('still_open', []))} · "
                       f"Newly introduced: {len(verify.get('new', []))}</p>{survival_html}</div>")
    estate = result.get("estate")
    estate_html = ""
    if estate:
        erows = "".join(f"<tr><td>{html.escape(u)}</td><td>{r['score']}/100</td><td>{r['findings']}</td></tr>"
                        for u, r in estate["perTarget"].items())
        estate_html = (f"<div class='card'><h2>Estate rollup — {estate['estateScore']}/100</h2>"
                       f"<p><small>{html.escape(estate['formula'])}</small></p>"
                       f"<table><tr><th>Target</th><th>Score</th><th>Findings</th></tr>{erows}</table></div>")
    paths = result.get("attackPaths") or []
    paths_html = ""
    if paths:
        from .attackpath import render_paths_svg
        prows = "".join(
            f"<tr><td>{p['blast_radius']}</td><td>{html.escape(p['impact'])}</td>"
            f"<td>{html.escape(p['entry'])}</td><td>{html.escape(p['narrative'])}"
            f"<br><small><em>{html.escape(p.get('scenario', ''))}</em></small></td></tr>"
            for p in paths[:10])
        paths_html = (f"<div class='card'><h2>Attack paths — how findings combine into breaches</h2>"
                      f"{render_paths_svg(paths, findings)}"
                      f"<table><tr><th>Blast</th><th>Impact</th><th>Entry</th><th>Path</th></tr>{prows}</table></div>")
    risk = result.get("risk") or {}
    risk_html = ""
    if risk.get("paths"):
        rrows = "".join(
            f"<tr><td>{html.escape(r['impact'])}</td><td>{r['blast_radius']}</td>"
            f"<td>${r['low_usd']:,} – ${r['high_usd']:,}</td></tr>" for r in risk["paths"][:10])
        est = risk["estate"]
        risk_html = (f"<div class='card'><h2>Risk in money (ESTIMATE)</h2>"
                     f"<p><small>{html.escape(risk['methodology'])}</small></p>"
                     f"<table><tr><th>Impact</th><th>Blast</th><th>Expected loss (USD/yr)</th></tr>{rrows}</table>"
                     f"<p><strong>Estate planning range: ${est['low_usd']:,} – ${est['high_usd']:,}/yr</strong></p></div>")
    history = result.get("history") or []
    history_html = ""
    if len(history) >= 2:
        scores = [h.get("score", 0) for h in history]
        w, hgt, pad = 640, 140, 24
        xs = [pad + i * (w - 2 * pad) / (len(scores) - 1) for i in range(len(scores))]
        ys = [hgt - pad - (s / 100.0) * (hgt - 2 * pad) for s in scores]
        points = " ".join(f"{x:.0f},{y:.0f}" for x, y in zip(xs, ys))
        dots = "".join(f"<circle cx='{x:.0f}' cy='{y:.0f}' r='4' fill='#2f6fed'/>"
                       f"<text x='{x:.0f}' y='{y - 8:.0f}' fill='#e6edf3' font-size='11' text-anchor='middle'>{s}</text>"
                       for x, y, s in zip(xs, ys, scores))
        history_html = (f"<div class='card'><h2>Posture history</h2>"
                        f"<svg width='{w}' height='{hgt}' role='img' aria-label='Posture score history'>"
                        f"<polyline points='{points}' fill='none' stroke='#2f6fed' stroke-width='2'/>{dots}</svg>"
                        f"<p><small>{len(scores)} runs · latest {scores[-1]}/100 · "
                        f"regressions (closed→reopened) fire alerts in continuous monitoring.</small></p></div>")
    timings = result.get("probeTimings") or []
    timings_html = ""
    if timings:
        trows = "".join(f"<tr><td>{html.escape(t['probe'])}</td><td>{t['seconds']}s</td><td>{t['findings']}</td></tr>"
                        for t in sorted(timings, key=lambda t: -t["seconds"])[:12])
        timings_html = (f"<div class='card'><h2>Probe timings (slowest 12)</h2>"
                        f"<table><tr><th>Probe</th><th>Time</th><th>Findings</th></tr>{trows}</table></div>")
    badges = " · ".join(f"{s}: {counts.get(s, 0)}" for s in SEV_ORDER)
    filter_buttons = "".join(
        f"<button class='fbtn' data-filter='{s}'>{s} ({counts.get(s, 0)})</button>"
        for s in ["all"] + SEV_ORDER)
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>AegisOps Report — {score}/100</title>
<style>body{{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:2rem;max-width:1100px}}
.card{{background:#131c30;border:1px solid #26324d;border-radius:12px;padding:1rem;margin:1rem 0}}
table{{width:100%;border-collapse:collapse}}td,th{{border-bottom:1px solid #26324d;padding:.5rem;text-align:left;vertical-align:top}}
.sev-critical{{color:#ff6b6b;font-weight:700}}.sev-high{{color:#ffa94d;font-weight:700}}
.sev-medium{{color:#ffd43b}}.sev-low{{color:#8ce99a}}.sev-info{{color:#9db2d5}}
pre{{white-space:pre-wrap;font-size:.85em;color:#c9d8f2}}small{{color:#9db2d5}}
.score{{font-size:2.2rem;font-weight:800}}
.fbtn{{background:#0b1220;color:#e6edf3;border:1px solid #26324d;border-radius:8px;padding:.35rem .7rem;margin:.15rem;cursor:pointer;text-transform:capitalize}}
.fbtn.active{{background:#2f6fed;color:#fff}}
@media print{{body{{background:#fff;color:#111;margin:1rem}}.card{{background:#fff;border-color:#bbb}}
.fbtn,.noprint{{display:none}}pre{{color:#333}}small{{color:#555}}
.sev-critical,.sev-high,.sev-medium,.sev-low,.sev-info{{color:#111}}}}</style></head><body>
<h1>AegisOps Security Posture Report</h1>
<div class='card'><span class='score'>{score}/100</span><p>{badges}</p>
<p><small>Findings (environment-labeled): {html.escape((result.get('environment') or environment_summary(result))['label'])}</small></p>
<button class='fbtn noprint' onclick='window.print()'>Print / save PDF</button></div>
{estate_html}
{history_html}
<div class='card'><h2>Agent trace</h2><ul>{trace}</ul></div>
<div class='card'><h2>Findings ({len(findings)})</h2>
<div class='noprint'>{filter_buttons}</div>
<table id='findings'><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Fix</th></tr>{rows}</table></div>
{paths_html}
{risk_html}
{verify_html}
{timings_html}
<h2>Remediation artifacts</h2>{actions}
<p><small>Generated autonomously by AegisOps. Re-run after fixes to verify closure.</small></p>
<script>
document.querySelectorAll('.fbtn[data-filter]').forEach(function(b){{
  b.addEventListener('click', function(){{
    document.querySelectorAll('.fbtn[data-filter]').forEach(function(x){{x.classList.remove('active');}});
    b.classList.add('active');
    var f = b.getAttribute('data-filter');
    document.querySelectorAll('#findings tr[data-sev]').forEach(function(r){{
      r.style.display = (f === 'all' || r.getAttribute('data-sev') === f) ? '' : 'none';
    }});
  }});
}});
</script>
</body></html>"""
