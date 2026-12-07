"""End-to-end AegisOps v9 demo: weak target -> findings -> artifacts -> verify.

Writes aegisops-report-v9.json/.md/.html + SARIF + downloadable artifacts +
agent trace at the project root. Loopback only. v7/v8 files untouched.
"""
import json, os, sys, threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops.agent import AegisAgent, write_artifacts
from aegisops.report import render_markdown, render_html
from aegisops.sarif import render_sarif, validate_sarif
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
    fixed_result = AegisAgent(["http://127.0.0.1:8766"], log=lambda *_: None).run()
    result["fixedScore"] = fixed_result["score"]
    json.dump(result, open(os.path.join(ROOT, "aegisops-report-v9.json"), "w"), indent=2)
    open(os.path.join(ROOT, "aegisops-report-v9.md"), "w").write(render_markdown(result))
    open(os.path.join(ROOT, "aegisops-report-v9.html"), "w").write(render_html(result))
    sarif = render_sarif(result)
    assert validate_sarif(sarif) == [], validate_sarif(sarif)
    json.dump(sarif, open(os.path.join(ROOT, "aegisops-report-v9.sarif.json"), "w"), indent=2)
    art_dir = os.path.join(ROOT, "artifacts-v9")
    written = write_artifacts(result["actions"], art_dir)
    with open(os.path.join(ROOT, "agent-trace-v9.log"), "w") as fh:
        for step in result["trace"]:
            fh.write(f"[{step['phase']}] {step['message']}\n")
    weak.shutdown(); fixed.shutdown()
    from collections import Counter
    counts = Counter(f["severity"] for f in result["findings"])
    print(f"\nPosture score: {result['score']}/100 weak · {result['fixedScore']}/100 fixed")
    print(f"Findings: {len(result['findings'])} {dict(counts)} · Artifacts: {len(result['actions'])}")
    print(f"Artifacts written: {len(written)} files in artifacts-v9/")
    v = result["verify"]
    print(f"Verify loop: {len(v['resolved'])} resolved, {len(v['still_open'])} still open, "
          f"{len(v['new'])} newly introduced")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['title']}  ({f['target']})")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
