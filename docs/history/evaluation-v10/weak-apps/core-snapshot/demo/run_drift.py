"""Drift monitoring exercise: two scheduled AegisOps runs over the demo estate
with one seeded change between them.

Run 1 probes the weak shop. Then the estate changes: the XSS reflection is
fixed, but a new /.aws/credentials path is exposed. Run 2 re-probes and the
diff reports resolved / new / drifted findings — the SaaS-path evidence:
continuous posture monitoring, not one-shot scanning.

Writes drift-report.json + drift-report.md at the project root. Loopback only.
"""
import html, json, os, sys, threading
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops.agent import AegisAgent, posture_score
from demo.target_server import WeakHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class DriftedHandler(WeakHandler):
    """The estate after a deploy: XSS fixed, new cloud-credential exposure."""
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/search":
            q = html.escape((parse_qs(parsed.query).get("q") or [""])[0])
            self._send(200, f"<h1>Results for {q}</h1>".encode())
            return
        if parsed.path == "/.aws/credentials":
            self._send(200, b"[default]\naws_access_key_id=demo-not-real\naws_secret_access_key=demo\n")
            return
        super().do_GET()

def serve(handler, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

def _norm(evidence):
    import re
    return re.sub(r":\d{4,5}\b", ":PORT", evidence or "")

def diff_runs(before, after):
    b = {f["title"]: f for f in before}
    a = {f["title"]: f for f in after}
    resolved = sorted(set(b) - set(a))
    new = sorted(set(a) - set(b))
    drifted = sorted(t for t in set(a) & set(b)
                     if a[t]["severity"] != b[t]["severity"]
                     or _norm(a[t]["evidence"]) != _norm(b[t]["evidence"]))
    return {"resolved": resolved, "new": new, "drifted": drifted}

def main():
    weak = serve(WeakHandler, 8767)
    run1 = AegisAgent(["http://127.0.0.1:8767"], log=lambda *_: None).run()
    weak.shutdown(); weak.server_close()
    drifted = serve(DriftedHandler, 8768)
    run2 = AegisAgent(["http://127.0.0.1:8768"], log=lambda *_: None).run()
    drifted.shutdown(); drifted.server_close()
    diff = diff_runs(run1["findings"], run2["findings"])
    report = {
        "seededChange": "XSS reflection fixed; /.aws/credentials newly exposed",
        "scoreBefore": run1["score"], "scoreAfter": run2["score"],
        "findingsBefore": len(run1["findings"]), "findingsAfter": len(run2["findings"]),
        **diff,
    }
    json.dump(report, open(os.path.join(ROOT, "drift-report.json"), "w"), indent=2)
    lines = ["# AegisOps drift report — scheduled re-probe diff", "",
             f"Seeded change between runs: {report['seededChange']}.",
             f"Posture score: {report['scoreBefore']} → {report['scoreAfter']} · "
             f"Findings: {report['findingsBefore']} → {report['findingsAfter']}", "",
             "## Resolved since last run"]
    lines += [f"- ✅ {t}" for t in diff["resolved"]] or ["- (none)"]
    lines += ["", "## New since last run"]
    lines += [f"- 🔴 {t}" for t in diff["new"]] or ["- (none)"]
    lines += ["", "## Drifted (same finding, changed evidence/severity)"]
    lines += [f"- 🟡 {t}" for t in diff["drifted"]] or ["- (none)"]
    lines += ["", "AegisOps drift mode re-probes on a schedule and diffs runs, so a deploy "
              "that fixes one hole while opening another is caught the same day — "
              "continuous posture monitoring, not one-shot scanning."]
    open(os.path.join(ROOT, "drift-report.md"), "w").write("\n".join(lines) + "\n")
    print(json.dumps(report, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
