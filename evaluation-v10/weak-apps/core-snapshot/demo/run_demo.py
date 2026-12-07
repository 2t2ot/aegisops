"""End-to-end AegisOps demo: weak target -> findings -> artifacts -> verify on fixed target.

Writes aegisops-report.json/.md/.html at the project root. Loopback only.
"""
import json, os, sys, threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops.agent import AegisAgent
from aegisops.report import render_markdown, render_html
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGES = [("lodash", "4.17.20", "npm"), ("express", "4.17.1", "npm")]

def serve(handler, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

def main():
    weak = serve(WeakHandler, 8765)
    fixed = serve(FixedHandler, 8766)
    agent = AegisAgent(["http://127.0.0.1:8765"], PACKAGES)
    result = agent.run()
    result["verify"] = agent.verify_against(["http://127.0.0.1:8766"])
    json.dump(result, open(os.path.join(ROOT, "aegisops-report-v8.json"), "w"), indent=2)
    open(os.path.join(ROOT, "aegisops-report-v8.md"), "w").write(render_markdown(result))
    open(os.path.join(ROOT, "aegisops-report-v8.html"), "w").write(render_html(result))
    weak.shutdown(); fixed.shutdown()
    print(f"\nPosture score: {result['score']}/100")
    print(f"Findings: {len(result['findings'])} · Artifacts: {len(result['actions'])}")
    v = result["verify"]
    print(f"Verify loop: {len(v['resolved'])} resolved, {len(v['still_open'])} still open, "
          f"{len(v['new'])} newly introduced")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['title']}  ({f['target']})")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
