"""Plugin API proof: the shipped example probe (server-banner) loads,
fires on the weak shop, and a crashing plugin is isolated.
Receipt: plugin-receipt.json."""
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from aegisops.agent import AegisAgent
from aegisops.plugins import load_plugins, ProbeRegistry, run_plugin_probe

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    weak = serve(WeakHandler, 8805)
    fixed = serve(FixedHandler, 8806)
    try:
        registry, errors = load_plugins(os.path.join(ROOT, "plugins"))
        result = AegisAgent(["http://127.0.0.1:8805"],
                            plugins_dir=os.path.join(ROOT, "plugins"),
                            log=lambda *_: None, seed=42).run()
        plugin_findings = [f for f in result["findings"] if f["check"] == "server-banner"]
        # Crash isolation: a broken plugin yields an info finding, not a crash.
        tmp = tempfile.mkdtemp(prefix="aegisops-plugin-")
        with open(os.path.join(tmp, "broken.py"), "w") as fh:
            fh.write("def check_boom(base):\n    raise RuntimeError('boom')\n"
                     "def register(registry):\n"
                     "    registry.register('boom', check_boom,\n"
                     "                      owasp='A05:2021 Security Misconfiguration',\n"
                     "                      cwe='CWE-693 Protection Mechanism Failure')\n")
        reg2, _ = load_plugins(tmp)
        probe = reg2.probes()[0]
        isolated = run_plugin_probe(probe, "http://127.0.0.1:8805")
        receipt = {"plugins_loaded": len(registry), "load_errors": errors,
                   "plugin_findings": [{"severity": f["severity"], "title": f["title"],
                                        "evidence": f["evidence"]} for f in plugin_findings],
                   "crash_isolated": bool(isolated) and isolated[0]["severity"] == "info",
                   "crash_finding": isolated[0]["title"] if isolated else ""}
        with open(os.path.join(ROOT, "plugin-receipt.json"), "w") as fh:
            json.dump(receipt, fh, indent=2)
        print("plugins loaded:", len(registry), "errors:", errors)
        print("plugin findings:", len(plugin_findings))
        print("crash isolated:", receipt["crash_isolated"], receipt["crash_finding"])
    finally:
        weak.shutdown(); fixed.shutdown()


if __name__ == "__main__":
    main()
