"""Drift v10: three-run time machine (weak → drifted → fixed) with
pairwise diffs for the demo timeline scrubber + regression detection.
Writes drift-report-v10.json/.md + history-v10.json."""
import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from demo.run_drift import DriftedHandler, diff_runs
from aegisops.agent import AegisAgent
from aegisops.alerts import detect_regressions

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {"username": "alice", "password": "wonderland",
        "other_user": {"username": "bob", "password": "builder"},
        "victim_marker": "alice@example.com"}


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    runs = []
    servers = []
    try:
        for handler, port, label in ((WeakHandler, 8811, "weak (baseline)"),
                                     (DriftedHandler, 8812, "drifted (XSS fixed, /.aws exposed)"),
                                     (FixedHandler, 8813, "fixed")):
            srv = serve(handler, port)
            servers.append(srv)
            result = AegisAgent([f"http://127.0.0.1:{port}"], auth=AUTH,
                                log=lambda *_: None, seed=42).run()
            runs.append({"label": label, "score": result["score"],
                         "findings": result["findings"]})
            print(label, "score", result["score"], "findings", len(result["findings"]))
        diffs = {}
        for i in range(len(runs)):
            for j in range(len(runs)):
                if i != j:
                    diffs[f"{i}->{j}"] = diff_runs(runs[i]["findings"], runs[j]["findings"])
        # Regression check: weak after fixed would reopen everything closed.
        regression = detect_regressions(runs[0]["findings"], [runs[0], runs[2]])
        history = [{"label": r["label"], "score": r["score"],
                    "finding_count": len(r["findings"]),
                    "titles": sorted(f["title"] for f in r["findings"])} for r in runs]
        report = {"runs": [{"label": r["label"], "score": r["score"],
                            "findings": len(r["findings"])} for r in runs],
                  "diffs": diffs,
                  "regression_demo": {"reopened_if_weak_returns":
                                      len(regression["regressions"])}}
        with open(os.path.join(ROOT, "drift-report-v10.json"), "w") as fh:
            json.dump(report, fh, indent=2)
        with open(os.path.join(ROOT, "history-v10.json"), "w") as fh:
            json.dump({"history": history, "diffs": diffs}, fh, indent=2)
        d01 = diffs["0->1"]
        lines = ["# AegisOps drift report v10 — posture time machine", "",
                 f"Runs: " + " → ".join(f"{r['label']} ({r['score']}/100)" for r in runs), "",
                 "## Baseline → drifted (seeded deploy: XSS fixed, /.aws/credentials exposed)", "",
                 f"- Resolved: {len(d01['resolved'])}", f"- New: {len(d01['new'])}",
                 f"- Drifted: {len(d01['drifted'])}", "",
                 "## Regression semantics", "",
                 f"If the weak estate returned after the fixed run, "
                 f"{len(regression['regressions'])} findings would be closed→reopened "
                 "regressions and fire monitoring alerts (see saas-demo-receipt.json).", "",
                 "The demo timeline scrubber uses history-v10.json pairwise diffs: "
                 "pick any two runs → score delta + new/resolved/drifted."]
        with open(os.path.join(ROOT, "drift-report-v10.md"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        print("diff 0->1 resolved/new/drifted:", len(d01["resolved"]), len(d01["new"]), len(d01["drifted"]))
        print("regression demo reopened:", len(regression["regressions"]))
    finally:
        for s in servers:
            s.shutdown()


if __name__ == "__main__":
    main()
