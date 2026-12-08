"""AegisOps v12 recorded run: weak shop (auth profile + OSV + config scan)
→ reports, artifacts, evidence bundles, replay recording, verify loop
against the fixed shop + hardened configs with fix-survival mutations.
All numbers in the v12 docs come from this run's receipts."""
import hashlib
import json
import os
import sys
import threading
from collections import Counter
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from aegisops.agent import AegisAgent, write_artifacts
from aegisops import evidence as evidence_mod, owasp
from aegisops.report import render_markdown, render_html
from aegisops.sarif import render_sarif, validate_sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {"username": "alice", "password": "wonderland",
        "other_user": {"username": "bob", "password": "builder"},
        "victim_marker": "alice@example.com"}


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    weak = serve(WeakHandler, 8765)
    fixed = serve(FixedHandler, 8766)
    try:
        agent = AegisAgent(["http://127.0.0.1:8765"],
                           [("lodash", "4.17.20", "npm"), ("express", "4.17.1", "npm")],
                           auth=AUTH, config_dir=os.path.join(ROOT, "demo", "configs"),
                           parallel=6, seed=42)
        result = agent.run(record_path=os.path.join(ROOT, "recording-v12.json"))

        # Verify against the remediated deployment AND hardened configs.
        agent.config_dir = os.path.join(ROOT, "demo", "configs-fixed")
        verification = agent.verify_against(["http://127.0.0.1:8766"])
        agent.config_dir = os.path.join(ROOT, "demo", "configs")
        fixed_result = AegisAgent(["http://127.0.0.1:8766"], auth=AUTH,
                                  config_dir=os.path.join(ROOT, "demo", "configs-fixed"),
                                  log=lambda *_: None, seed=42).run()
        result["verify"] = verification
        result["fixedScore"] = fixed_result["score"]
        result["fixedFindings"] = len(fixed_result["findings"])

        with open(os.path.join(ROOT, "aegisops-report-v12.json"), "w") as f:
            json.dump(result, f, indent=2)
        with open(os.path.join(ROOT, "aegisops-report-v12.md"), "w") as f:
            f.write(render_markdown(result))
        with open(os.path.join(ROOT, "aegisops-report-v12.html"), "w") as f:
            f.write(render_html(result))
        sarif = render_sarif(result)
        errors = validate_sarif(sarif)
        assert errors == [], errors
        with open(os.path.join(ROOT, "aegisops-report-v12.sarif.json"), "w") as f:
            json.dump(sarif, f, indent=2)

        written = write_artifacts(result["actions"], os.path.join(ROOT, "artifacts-v12"))
        with open(os.path.join(ROOT, "agent-trace-v12.log"), "w") as f:
            for t in result["trace"]:
                f.write(f"[{t['phase']}] {t['message']}\n")

        manifest = evidence_mod.write_evidence_dir(
            result["findings"], os.path.join(ROOT, "evidence-v12"))
        with open(os.path.join(ROOT, "verify-v12.json"), "w") as f:
            json.dump(verification, f, indent=2)
        with open(os.path.join(ROOT, "OWASP-COVERAGE-v12.md"), "w") as f:
            f.write("# AegisOps OWASP coverage — v12 recorded run\n\n")
            f.write(owasp.render_coverage_markdown(result["findings"], run_label="v12 run"))
            f.write("\n")

        counts = Counter(f_["severity"] for f_ in result["findings"])
        sources = Counter(f_.get("source", "runtime") for f_ in result["findings"])
        print("SCORE", result["score"], "FIXED_SCORE", result["fixedScore"],
              "FIXED_FINDINGS", result["fixedFindings"])
        print("FINDINGS", len(result["findings"]), dict(counts), "SOURCES", dict(sources))
        print("ENVIRONMENT", result["environment"]["label"])
        print("ACTIONS", len(result["actions"]), "ARTIFACT_FILES", len(written))
        print("PATHS", len(result["attackPaths"]))
        print("EVIDENCE_BUNDLES", manifest["count"], "chain_head", manifest["head"][:16])
        print("VERIFY", len(verification["resolved"]), len(verification["still_open"]),
              len(verification["new"]))
        print("STILL_OPEN", verification["still_open"])
        print("SURVIVAL", verification["fixSurvival"]["summary"],
              "breached", verification["fixSurvival"]["breached"])
        for name in ("aegisops-report-v12.json", "aegisops-report-v12.sarif.json",
                     "recording-v12.json", "verify-v12.json"):
            data = open(os.path.join(ROOT, name), "rb").read()
            print(name, hashlib.sha256(data).hexdigest())
    finally:
        weak.shutdown()
        fixed.shutdown()


if __name__ == "__main__":
    main()
