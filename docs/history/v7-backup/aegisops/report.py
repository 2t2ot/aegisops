"""AegisOps report renderers: Markdown + standalone HTML (stdlib only)."""
import html

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

def _counts(findings):
    c = {s: 0 for s in SEV_ORDER}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c

def render_markdown(result):
    findings = result.get("findings", [])
    counts = _counts(findings)
    lines = [
        "# AegisOps Security Posture Report",
        "",
        f"**Posture score:** {result.get('score', 0)}/100",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for s in SEV_ORDER:
        lines.append(f"| {s} | {counts.get(s, 0)} |")
    lines += ["", "## Agent trace", ""]
    for t in result.get("trace", []):
        lines.append(f"- `[{t['phase']}]` {t['message']}")
    lines += ["", f"## Findings ({len(findings)})", ""]
    for f in findings:
        lines += [
            f"### [{f['severity'].upper()}] {f['title']}",
            "",
            f"- **Target:** `{f['target']}`",
            f"- **Check:** `{f['check']}` · **Priority:** {f.get('priority', '-')}",
            f"- **Evidence:** {f['evidence']}",
            f"- **Why it matters:** {f['why']}",
            f"- **Fix:** {f['fix']}",
            "",
        ]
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
    lines.append("_Generated autonomously by AegisOps. Re-run after fixes to verify closure._")
    return "\n".join(lines) + "\n"

def render_html(result):
    findings = result.get("findings", [])
    counts = _counts(findings)
    score = result.get("score", 0)
    rows = "".join(
        f"<tr><td class='sev-{f['severity']}'>{f['severity'].upper()}</td>"
        f"<td>{html.escape(f['title'])}<br><small>{html.escape(f['target'])}</small></td>"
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
        verify_html = (f"<div class='card'><h2>Verification loop</h2>"
                       f"<p>Resolved: {len(verify.get('resolved', []))} · "
                       f"Still open: {len(verify.get('still_open', []))} · "
                       f"Newly introduced: {len(verify.get('new', []))}</p></div>")
    badges = " · ".join(f"{s}: {counts.get(s, 0)}" for s in SEV_ORDER)
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>AegisOps Report — {score}/100</title>
<style>body{{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:2rem;max-width:1100px}}
.card{{background:#131c30;border:1px solid #26324d;border-radius:12px;padding:1rem;margin:1rem 0}}
table{{width:100%;border-collapse:collapse}}td,th{{border-bottom:1px solid #26324d;padding:.5rem;text-align:left;vertical-align:top}}
.sev-critical{{color:#ff6b6b;font-weight:700}}.sev-high{{color:#ffa94d;font-weight:700}}
.sev-medium{{color:#ffd43b}}.sev-low{{color:#8ce99a}}.sev-info{{color:#9db2d5}}
pre{{white-space:pre-wrap;font-size:.85em;color:#c9d8f2}}small{{color:#9db2d5}}
.score{{font-size:2.2rem;font-weight:800}}</style></head><body>
<h1>AegisOps Security Posture Report</h1>
<div class='card'><span class='score'>{score}/100</span><p>{badges}</p></div>
<div class='card'><h2>Agent trace</h2><ul>{trace}</ul></div>
<div class='card'><h2>Findings ({len(findings)})</h2>
<table><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Fix</th></tr>{rows}</table></div>
{verify_html}
<h2>Remediation artifacts</h2>{actions}
<p><small>Generated autonomously by AegisOps. Re-run after fixes to verify closure.</small></p>
</body></html>"""
