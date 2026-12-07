"""AegisOps dashboard server (stdlib). Serves the agent UI + /api/run."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from .agent import AegisAgent

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>AegisOps Agent</title>
<style>body{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:2rem}
.card{background:#131c30;border:1px solid #26324d;border-radius:12px;padding:1rem;margin:1rem 0}
.sev-critical{color:#ff6b6b}.sev-high{color:#ffa94d}.sev-medium{color:#ffd43b}.sev-low{color:#8ce99a}
input{width:60%;padding:.5rem;border-radius:8px;border:1px solid #26324d;background:#0b1220;color:#e6edf3}
button{padding:.5rem 1rem;border-radius:8px;border:0;background:#2f6fed;color:#fff;cursor:pointer}
pre{white-space:pre-wrap;font-size:.85em;color:#9db2d5}</style></head><body>
<h1>🛡 AegisOps — Autonomous Security Agent</h1>
<p>Give the agent a URL. It perceives, plans, acts, and verifies — on its own.</p>
<input id=u value="http://127.0.0.1:8765"> <button onclick=run()>Run agent</button>
<div id=out></div>
<script>
async function run(){document.getElementById('out').innerHTML='<div class=card>Agent working…</div>';
const r=await fetch('/api/run?url='+encodeURIComponent(document.getElementById('u').value));
const d=await r.json();
let h='<div class=card><h2>Posture score: '+d.score+'/100</h2><h3>Agent trace</h3><pre>'+
 d.trace.map(t=>'['+t.phase+'] '+t.message).join('\\n')+'</pre></div>';
h+='<div class=card><h3>Findings ('+d.findings.length+')</h3>'+d.findings.map(f=>
 '<p><b class=sev-'+f.severity+'>'+f.severity.toUpperCase()+'</b> '+f.title+'<br><small>'+f.target+' — '+f.fix+'</small></p>').join('')+'</div>';
h+='<div class=card><h3>Remediation artifacts ('+d.actions.length+')</h3>'+d.actions.map(a=>
 '<p><b>'+a.type+':</b> '+a.title+'</p>').join('')+'</div>';
document.getElementById('out').innerHTML=h;}
</script></body></html>"""

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/run"):
            from urllib.parse import urlparse, parse_qs
            url = parse_qs(urlparse(self.path).query).get("url", [""])[0]
            result = AegisAgent([url], log=lambda *_: None).run()
            body = json.dumps(result).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(body)
        else:
            self.send_response(200); self.send_header("Content-Type", "text/html")
            self.end_headers(); self.wfile.write(PAGE.encode())
    def log_message(self, *a): pass

if __name__ == "__main__":
    print("AegisOps dashboard: http://127.0.0.1:8790")
    HTTPServer(("127.0.0.1", 8790), H).serve_forever()
