"""Auditor-ready compliance report (v10): control-by-control evidence.

Maps findings to OWASP Top 10 (2021), CIS Controls v8, SOC 2 CC, and
ISO/IEC 27001:2022 Annex A. Language is honest throughout: a probe
result "supports evidence for" a control; it never certifies compliance.

Exports: printable HTML + a zero-dependency PDF (minimal stdlib PDF
writer — no external tooling required; the HTML remains the richer
artifact).
"""
import html
import os
import textwrap

from .compliance import ISO_NAMES

FRAMEWORKS = ("OWASP Top 10 (2021)", "CIS Controls v8", "SOC 2", "ISO/IEC 27001 Annex A")


def _control_rows(findings):
    """Rows: (framework, control, findings supporting evidence, status)."""
    rows = {}

    def add(framework, control, finding):
        key = (framework, control)
        rows.setdefault(key, []).append(finding)

    for f in findings:
        if f.get("owasp"):
            add("OWASP Top 10 (2021)", f["owasp"], f)
        for c in f.get("cis", []):
            add("CIS Controls v8", c, f)
        for c in f.get("soc2", []):
            add("SOC 2", f"SOC 2 {c}", f)
        for c in f.get("iso27001", []):
            add("ISO/IEC 27001 Annex A", c, f)
    out = []
    for framework in FRAMEWORKS:
        for (fw, control), fs in sorted(rows.items()):
            if fw != framework:
                continue
            out.append({"framework": fw, "control": control,
                        "findings": len(fs),
                        "evidence": "; ".join(sorted({f["title"] for f in fs}))[:300],
                        "status": "attention required" if fs else "no findings"})
    return out


def render_compliance_html(result, org="Demo organization", date="2026-12-07"):
    findings = result.get("findings", [])
    rows = _control_rows(findings)
    trs = "".join(
        f"<tr><td>{html.escape(r['framework'])}</td><td>{html.escape(r['control'])}</td>"
        f"<td>{r['findings']}</td><td>{html.escape(r['status'])}</td>"
        f"<td>{html.escape(r['evidence'])}</td></tr>" for r in rows)
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>AegisOps Compliance Evidence Report — {html.escape(org)}</title>
<style>body{{font-family:system-ui;background:#fff;color:#111;margin:2rem;max-width:1100px}}
table{{width:100%;border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:.45rem;text-align:left;vertical-align:top;font-size:.9em}}
h1{{font-size:1.4rem}}small{{color:#555}}@media print{{body{{margin:1rem}}}}</style></head><body>
<h1>Security Posture Compliance Evidence Report</h1>
<p><strong>Organization:</strong> {html.escape(org)} · <strong>Date:</strong> {date} ·
<strong>Posture score:</strong> {result.get('score', 0)}/100 · <strong>Findings:</strong> {len(findings)}</p>
<p><small>Prepared by AegisOps (autonomous security-posture agent). Each row lists controls for
which probe evidence was collected. A finding means the control area needs attention; the absence
of a finding in a row's scope is not a compliance certification. Methodology: BENCHMARK.md
(passive vs deep modes, adjudicated precision/recall, evidence bundles per finding).</small></p>
<table><tr><th>Framework</th><th>Control</th><th>Findings</th><th>Status</th><th>Evidence (finding titles)</th></tr>
{trs}</table>
<p><small>Frameworks: OWASP Top 10 (2021) · CIS Controls v8 · SOC 2 Trust Services Criteria ·
ISO/IEC 27001:2022 Annex A. Full per-finding evidence: AegisOps JSON report + evidence bundles
(sha256 hash-chained manifest).</small></p>
</body></html>"""


def _pdf_escape(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_compliance_pdf(result, org="Demo organization", date="2026-12-07"):
    """Minimal multi-page text PDF (stdlib only, Helvetica)."""
    rows = _control_rows(result.get("findings", []))
    lines = [
        "Security Posture Compliance Evidence Report",
        f"Organization: {org}   Date: {date}",
        f"Posture score: {result.get('score', 0)}/100   Findings: {len(result.get('findings', []))}",
        "",
        "Each row lists controls for which probe evidence was collected.",
        "A finding means the control area needs attention; absence of a",
        "finding is not a compliance certification. Methodology: BENCHMARK.md.",
        "",
    ]
    for r in rows:
        lines.append(f"{r['framework']} | {r['control']} | findings: {r['findings']} | {r['status']}")
        for wrapped in textwrap.wrap("Evidence: " + r["evidence"], 100):
            lines.append("  " + wrapped)
    lines += ["", "Frameworks: OWASP Top 10 (2021), CIS Controls v8, SOC 2,",
              "ISO/IEC 27001:2022 Annex A. Full evidence: AegisOps JSON report",
              "+ sha256 hash-chained evidence bundles."]
    # Paginate: 46 lines per page.
    pages = [lines[i:i + 46] for i in range(0, len(lines), 46)] or [[]]
    objects = []
    content_ids = []
    # Objects: 1 catalog, 2 pages, 3 font, then per page: page + content.
    next_id = 4
    page_ids = []
    for page_lines in pages:
        content = ["BT", "/F1 10 Tf", "40 800 Td", "13 TL"]
        for line in page_lines:
            content.append(f"({_pdf_escape(line[:110])}) Tj")
            content.append("T*")
        content.append("ET")
        stream = "\n".join(content).encode()
        content_ids.append(next_id + 1)
        page_ids.append(next_id)
        objects.append((next_id, f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
                                 f"/Contents {next_id + 1} 0 R /Resources << /Font << /F1 3 0 R >> >> >>"))
        objects.append((next_id + 1, None))  # stream placeholder
        objects[-1] = (next_id + 1, stream)
        next_id += 2
    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    header_objects = [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>"),
        (3, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"),
    ]
    all_objects = header_objects + objects
    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    for oid, body in sorted(all_objects):
        offsets[oid] = len(out)
        out += f"{oid} 0 obj\n".encode()
        if isinstance(body, bytes):
            out += f"<< /Length {len(body)} >>\nstream\n".encode() + body + b"\nendstream\n"
        else:
            out += body.encode() + b"\n"
        out += b"endobj\n"
    xref_pos = len(out)
    max_id = max(offsets)
    out += f"xref\n0 {max_id + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for oid in range(1, max_id + 1):
        out += f"{offsets.get(oid, 0):010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {max_id + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    return bytes(out)


def write_compliance_report(result, outdir, org="Demo organization", date="2026-12-07"):
    os.makedirs(outdir, exist_ok=True)
    html_path = os.path.join(outdir, "compliance-report.html")
    pdf_path = os.path.join(outdir, "compliance-report.pdf")
    with open(html_path, "w") as fh:
        fh.write(render_compliance_html(result, org=org, date=date))
    with open(pdf_path, "wb") as fh:
        fh.write(render_compliance_pdf(result, org=org, date=date))
    return [html_path, pdf_path]
