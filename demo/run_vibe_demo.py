"""Vibe-coding pack proof: detectors fire on the seeded vibe app, silent
on its fixed twin. Receipt: vibe-receipt.json."""
import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.vibe_app import VibeWeakHandler, VibeFixedHandler, ANON_KEY
from aegisops.agent import AegisAgent

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    weak = serve(VibeWeakHandler, 8795)
    fixed = serve(VibeFixedHandler, 8796)
    try:
        vibe_weak = {"supabase_url": "http://127.0.0.1:8795", "anon_key": ANON_KEY,
                     "firebase_url": "http://127.0.0.1:8795"}
        vibe_fixed = {"supabase_url": "http://127.0.0.1:8796", "anon_key": ANON_KEY,
                      "firebase_url": "http://127.0.0.1:8796"}
        weak_result = AegisAgent(["http://127.0.0.1:8795"], vibe=vibe_weak,
                                 log=lambda *_: None, seed=42).run()
        fixed_result = AegisAgent(["http://127.0.0.1:8796"], vibe=vibe_fixed,
                                  log=lambda *_: None, seed=42).run()
        vibe_checks = ("vibe-keys", "supabase-rls", "firebase-rules")
        weak_vibe = [f for f in weak_result["findings"] if f["check"] in vibe_checks]
        fixed_vibe = [f for f in fixed_result["findings"] if f["check"] in vibe_checks]
        receipt = {
            "weak_score": weak_result["score"], "fixed_score": fixed_result["score"],
            "weak_vibe_findings": [{"check": f["check"], "severity": f["severity"],
                                    "title": f["title"], "evidence": f["evidence"]}
                                   for f in weak_vibe],
            "fixed_vibe_findings": [{"check": f["check"], "title": f["title"]}
                                    for f in fixed_vibe],
            "weak_total_findings": len(weak_result["findings"]),
            "fixed_total_findings": len(fixed_result["findings"]),
        }
        with open(os.path.join(ROOT, "vibe-receipt.json"), "w") as fh:
            json.dump(receipt, fh, indent=2)
        print("WEAK vibe findings:", len(weak_vibe))
        for f in weak_vibe:
            print(f"  [{f['severity']}] {f['check']}: {f['title']}")
            print(f"      evidence: {f['evidence'][:140]}")
        print("FIXED vibe findings:", len(fixed_vibe))
        print("scores weak/fixed:", weak_result["score"], fixed_result["score"])
    finally:
        weak.shutdown()
        fixed.shutdown()


if __name__ == "__main__":
    main()
