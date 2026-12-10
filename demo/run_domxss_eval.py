"""v15 DOM-XSS dataflow eval (loopback only).

Runs the framework-aware dataflow engine over named weak/fixed pattern
pairs: every weak pattern must fire, every fixed twin must stay
silent. Also runs check_dom_xss end-to-end against weak/fixed SPA
bundles served on loopback. Writes evaluation-v15/domxss.json.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import netpolicy, tools

# Loopback lab targets: install the explicit authorized-lab policy
# (production default blocks loopback; this eval is loopback-only).
tools.set_netpolicy(netpolicy.NetPolicy(allow_loopback_lab=True))

WEAK_PORT = 28841
FIXED_PORT = 28842

PATTERNS = [
    ("multi-hop assignment chain",
     "const a = location.hash;\nconst b = a;\nconst c = '<p>' + b;\nel.innerHTML = c;",
     "const a = location.hash;\nconst b = a;\nel.textContent = b;"),
    ("helper sink function (interprocedural)",
     "function render(x) { el.innerHTML = x; }\nconst q = location.hash;\nrender(q);",
     "function render(x) { el.textContent = x; }\nconst q = location.hash;\nrender(q);"),
    ("helper return taint",
     "function wrap(x) { return '<b>' + x + '</b>'; }\nel.innerHTML = wrap(location.search);",
     "function wrap(x) { return DOMPurify.sanitize(x); }\nel.innerHTML = wrap(location.search);"),
    ("chained helpers",
     "function inner(x) { return x; }\nfunction outer(x) { return inner(x); }\nel.innerHTML = outer(location.hash);",
     "function inner(x) { return DOMPurify.sanitize(x); }\nfunction outer(x) { return inner(x); }\nel.innerHTML = outer(location.hash);"),
    ("React dangerouslySetInnerHTML + router param",
     "const { id } = useParams();\nconst el = <div dangerouslySetInnerHTML={{__html: id}} />;",
     "const { id } = useParams();\nconst el = <div>{id}</div>;"),
    ("Vue v-html + route query",
     "const q = route.query.q;\nconst tpl = '<div v-html=\"q\"></div>';",
     "const q = route.query.q;\nconst tpl = '<div>{{ q }}</div>';"),
    ("Angular trust bypass",
     "const q = route.params.id;\nthis.html = this.sanitizer.bypassSecurityTrustHtml(q);",
     "const q = route.params.id;\nthis.html = q;"),
    ("Angular [innerHTML] binding",
     "const q = route.query.q;\nconst tpl = '<div [innerHTML]=\"q\"></div>';",
     "const q = route.query.q;\nconst tpl = '<div>{{ q }}</div>';"),
    ("Svelte {@html}",
     "const q = location.search;\nconst tpl = '{@html q}';",
     "const q = location.search;\nconst tpl = '<div>{q}</div>';"),
    ("jQuery .html()",
     "const h = location.hash;\n$('#x').html(h);",
     "const h = location.hash;\n$('#x').text(h);"),
    ("postMessage without origin check",
     "window.addEventListener('message', (e) => { el.innerHTML = e.data; });",
     "window.addEventListener('message', (e) => { if (e.origin !== 'https://ok.example') return; el.innerHTML = e.data; });"),
    ("postMessage sanitized data",
     "window.addEventListener('message', (e) => { el.innerHTML = e.data; });",
     "window.addEventListener('message', (e) => { el.innerHTML = DOMPurify.sanitize(e.data); });"),
    ("sanitizer alias",
     "const q = location.hash;\nel.innerHTML = q;",
     "const clean = DOMPurify.sanitize;\nconst q = location.hash;\nel.innerHTML = clean(q);"),
    ("clean reassignment kills taint",
     "let q = location.hash;\nel.innerHTML = q;",
     "let q = location.hash;\nq = 'safe';\nel.innerHTML = q;"),
    ("eval code sink (high)",
     "eval(location.hash);",
     "eval('tick()');"),
    ("setTimeout string sink",
     "const c = location.hash;\nsetTimeout(c, 100);",
     "const c = location.hash;\nsetTimeout(() => tick(c), 100);"),
    ("template literal sink",
     "const q = location.search;\nel.innerHTML = `<p>${q}</p>`;",
     "const q = location.search;\nel.innerHTML = `<p>${DOMPurify.sanitize(q)}</p>`;"),
    ("partial sanitize still fires",
     "el.innerHTML = DOMPurify.sanitize(location.hash) + location.search;",
     "el.innerHTML = DOMPurify.sanitize(location.hash) + DOMPurify.sanitize(location.search);"),
]

WEAK_JS = """
function render(x) { document.getElementById('out').innerHTML = x; }
const { id } = useParams();
render(id);
window.addEventListener('message', (e) => { document.getElementById('msg').innerHTML = e.data; });
const q = route.query.q;
const tpl = '<div v-html="q"></div>';
const el = <div dangerouslySetInnerHTML={{__html: q}} />;
"""

FIXED_JS = """
function render(x) { document.getElementById('out').textContent = x; }
const { id } = useParams();
render(id);
window.addEventListener('message', (e) => {
  if (e.origin !== 'https://ok.example') return;
  document.getElementById('msg').innerHTML = DOMPurify.sanitize(e.data);
});
const q = route.query.q;
const tpl = '<div>{{ q }}</div>';
const el = <div>{q}</div>;
"""


def _handler(js):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/app.js":
                body, ctype = js, "application/javascript"
            else:
                body, ctype = "<html><script src='/app.js'></script></html>", "text/html"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    return H


def main():
    rows = []
    ok = True
    for name, weak, fixed in PATTERNS:
        wf = tools.evaluate_dom_xss(weak, "http://127.0.0.1/app.js")
        ff = tools.evaluate_dom_xss(fixed, "http://127.0.0.1/app.js")
        row_ok = len(wf) >= 1 and len(ff) == 0
        ok = ok and row_ok
        rows.append({"pattern": name, "weak_findings": len(wf),
                     "fixed_findings": len(ff), "pass": row_ok,
                     "weak_evidence": wf[0]["evidence"] if wf else None})
        print(f"{'PASS' if row_ok else 'FAIL'}  {name}: weak={len(wf)} fixed={len(ff)}")

    servers = []
    for port, js in ((WEAK_PORT, WEAK_JS), (FIXED_PORT, FIXED_JS)):
        srv = ThreadingHTTPServer(("127.0.0.1", port), _handler(js))
        srv.allow_reuse_address = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    try:
        weak_http = tools.check_dom_xss(f"http://127.0.0.1:{WEAK_PORT}")
        fixed_http = tools.check_dom_xss(f"http://127.0.0.1:{FIXED_PORT}")
    finally:
        for srv in servers:
            srv.shutdown()
    http_ok = len(weak_http) >= 4 and len(fixed_http) == 0
    ok = ok and http_ok
    print(f"{'PASS' if http_ok else 'FAIL'}  HTTP bundles: weak={len(weak_http)} fixed={len(fixed_http)}")
    for f in weak_http:
        print("   ", f["evidence"][:170])

    out = {
        "version": "v15",
        "engine": "framework-aware DOM-XSS dataflow (flow-sensitive taint, interprocedural summaries, framework sinks, postMessage origin modeling)",
        "patterns": rows,
        "patterns_passed": sum(1 for r in rows if r["pass"]),
        "patterns_total": len(rows),
        "http_weak_findings": len(weak_http),
        "http_fixed_findings": len(fixed_http),
        "http_weak_evidence": [f["evidence"] for f in weak_http],
        "all_pass": ok,
    }
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    outdir = os.path.join(root, "evaluation-v15")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "domxss.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    print(f"wrote evaluation-v15/domxss.json  all_pass={ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
