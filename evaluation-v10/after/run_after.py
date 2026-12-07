"""Post-FP-fix after-eval: current core vs S3 trap-safe + Juice Shop.

Before numbers (frozen core-snapshot, WEAK-APPS.md): S3 33 findings
(3 TP + 30 FP, precision 9.1%); Juice Shop 20 findings (5 TP + 1 bonus
+ 14 FP, precision 30.0%). This run repeats the same apps/mode with
the FP-fixed core and adjudicates against the same ground truth.
"""
import json
import os
import sys
import threading
from collections import Counter
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "evaluation-v10", "weak-apps", "apps"))
sys.path.insert(0, os.path.join(ROOT, "evaluation-v10", "weak-apps"))

from aegisops.agent import AegisAgent
from gt_definitions import AUTH_PROFILES


def run_agent(url, auth=None):
    agent = AegisAgent([url], auth=auth, parallel=1, seed=42, log=lambda *a: None)
    return agent.run()


def summarize(name, result):
    counts = Counter(f["severity"] for f in result["findings"])
    print(f"{name}: score={result['score']} findings={len(result['findings'])} {dict(counts)}")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['check']}: {f['title']}")
    return {"score": result["score"], "findings": len(result["findings"]),
            "titles": [f"{f['check']}: {f['title']}" for f in result["findings"]]}


def main():
    out = {}
    # S3 trap-safe on loopback (seeded app, same GT as before-run).
    from seeded_apps import S3Trap
    srv = ThreadingHTTPServer(("127.0.0.1", 19215), S3Trap)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        result = run_agent("http://127.0.0.1:19215", auth=AUTH_PROFILES["s3"])
        out["s3"] = summarize("S3 trap-safe (after FP fixes)", result)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "s3-after.json"), "w") as fh:
            json.dump(result, fh, indent=2)
    finally:
        srv.shutdown(); srv.server_close()

    # Juice Shop if reachable on 3000 (started separately).
    import urllib.request
    try:
        urllib.request.urlopen("http://127.0.0.1:3000/", timeout=5)
        juice_up = True
    except Exception:
        juice_up = False
    if juice_up:
        result = run_agent("http://127.0.0.1:3000")
        out["juice"] = summarize("Juice Shop (after FP fixes)", result)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "juice-after.json"), "w") as fh:
            json.dump(result, fh, indent=2)
    else:
        print("Juice Shop not reachable on 127.0.0.1:3000 — skipped")
        out["juice"] = None

    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "after-summary.json"), "w") as fh:
        json.dump(out, fh, indent=2)


if __name__ == "__main__":
    main()
