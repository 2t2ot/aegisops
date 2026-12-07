"""Honeytoken canary proof: plant → harvest → use → detection alert.

The weak estate's /.env carries a canary key. A simulated attacker step
(harvest .env, present the key to the canary listener) triggers the
honeytoken probe's critical alert artifact. Loopback only.
Receipt: honeytoken-receipt.json."""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler, CANARY_KEY
from aegisops.agent import AegisAgent
from aegisops import tools

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HITS = []


class CanaryListener(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/log"):
            body = json.dumps({"hits": HITS}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404); self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = json.loads(self.rfile.read(n) or b"{}")
        if data.get("key") == CANARY_KEY:
            HITS.append({"source": "simulated-attacker", "time": time.time(),
                         "key": CANARY_KEY})
        self.send_response(200); self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    weak = serve(WeakHandler, 8801)
    listener = serve(CanaryListener, 8802)
    try:
        # Before: no hits -> probe silent.
        before = tools.check_honeytoken("http://127.0.0.1:8802/log")
        # Simulated attacker: harvest /.env, extract canary, use it.
        _st, _h, env_body = tools.http_get("http://127.0.0.1:8801/.env", timeout=5)
        harvested = CANARY_KEY in env_body
        tools.http_send("http://127.0.0.1:8802/use", method="POST",
                        data=json.dumps({"key": CANARY_KEY}),
                        headers={"Content-Type": "application/json"}, timeout=5)
        # Agent run with canary wiring -> critical alert finding + artifact.
        result = AegisAgent(["http://127.0.0.1:8801"],
                            canary_log_url="http://127.0.0.1:8802/log",
                            log=lambda *_: None, seed=42).run()
        alerts = [f for f in result["findings"] if f["check"] == "honeytoken"]
        receipt = {"canary_planted_in_env": harvested,
                   "probe_silent_before_use": len(before) == 0,
                   "hits": len(HITS),
                   "alert_findings": [{"severity": f["severity"], "title": f["title"],
                                       "evidence": f["evidence"]} for f in alerts],
                   "score": result["score"]}
        with open(os.path.join(ROOT, "honeytoken-receipt.json"), "w") as fh:
            json.dump(receipt, fh, indent=2)
        print("canary harvested from /.env:", harvested)
        print("probe silent before use:", len(before) == 0)
        print("alert findings:", len(alerts), [f["severity"] for f in alerts])
    finally:
        weak.shutdown(); listener.shutdown()


if __name__ == "__main__":
    main()
