"""Estate mode demo (v10): weak + fixed + partially-fixed + legacy shops,
estate rollup score, per-target table, and a measured parallel-vs-
sequential timing receipt (median of 3, honest)."""
import json
import os
import statistics
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from http.server import ThreadingHTTPServer

from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from demo.variant_targets import PartiallyFixedHandler, LegacyHandler
from aegisops.agent import AegisAgent

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {"username": "alice", "password": "wonderland",
        "other_user": {"username": "bob", "password": "builder"},
        "victim_marker": "alice@example.com"}


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    servers = [serve(WeakHandler, 8771), serve(FixedHandler, 8772),
               serve(PartiallyFixedHandler, 8773), serve(LegacyHandler, 8774)]
    targets = ["http://127.0.0.1:8771", "http://127.0.0.1:8772",
               "http://127.0.0.1:8773", "http://127.0.0.1:8774"]
    names = {targets[0]: "weak shop", targets[1]: "fixed shop",
             targets[2]: "partially-fixed shop", targets[3]: "legacy shop"}
    try:
        result = AegisAgent(targets, auth=AUTH, parallel=6, seed=42,
                            log=lambda *_: None).run()
        estate = result["estate"]
        print("ESTATE_SCORE", estate["estateScore"])
        for url, row in estate["perTarget"].items():
            print(f"  {names.get(url, url)}: score {row['score']} "
                  f"findings {row['findings']} {row['counts']}")
        print("TOTAL_FINDINGS", len(result["findings"]))

        # Measured parallel speedup: same estate, parallel=1 vs 6, median of 3.
        timings = {}
        for workers in (1, 6):
            runs = []
            for _ in range(3):
                t0 = time.time()
                AegisAgent(targets, auth=AUTH, parallel=workers, seed=42,
                           log=lambda *_: None).run()
                runs.append(time.time() - t0)
            timings[workers] = round(statistics.median(runs), 2)
        speedup = round(timings[1] / timings[6], 2) if timings[6] else 0
        print("TIMING sequential", timings[1], "s · parallel(6)", timings[6],
              "s · speedup", speedup, "x")

        receipt = {"estate_score": estate["estateScore"], "formula": estate["formula"],
                   "per_target": [
            {"target": url, **row, "name": names.get(url, url)}
            for url, row in estate["perTarget"].items()],
            "total_findings": len(result["findings"]),
            "timing": {"sequential_seconds_median": timings[1],
                       "parallel6_seconds_median": timings[6],
                       "speedup_x": speedup, "runs_each": 3},
            "probe_timings": result["probeTimings"]}
        with open(os.path.join(ROOT, "estate-receipt.json"), "w") as f:
            json.dump(receipt, f, indent=2)
        with open(os.path.join(ROOT, "estate-report-v10.json"), "w") as f:
            json.dump(result, f, indent=2)
    finally:
        for s in servers:
            s.shutdown()


if __name__ == "__main__":
    main()
