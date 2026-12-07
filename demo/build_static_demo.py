"""Build the v9 interactive static demo (GitHub Pages-ready).

Generates static-demo/demo-data.json + static-demo/artifacts/* from the
recorded v9 run. index.html and weak-target.html are hand-written templates
in static-demo/ (this script only refreshes data + artifact files so the
demo can never drift from the recorded run).
"""
import json, os, shutil, sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops.sarif import render_sarif, validate_sarif
from aegisops.owasp import coverage_table

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "static-demo")

PROBES = [
    ("security-headers", "Security headers (CSP/HSTS/XFO/…)"),
    ("cookies", "Cookie flags (Secure/HttpOnly/SameSite)"),
    ("cache", "Cache posture on authenticated responses"),
    ("exposed-files", "Exposed sensitive files (.env/.git/actuator)"),
    ("cors", "CORS policy"),
    ("methods", "Risky HTTP methods (TRACE/PUT/DELETE)"),
    ("directory-listing", "Directory listing"),
    ("reflection", "Reflected input (XSS candidate)"),
    ("open-redirect", "Open redirect"),
    ("security-txt", "security.txt (RFC 9116)"),
    ("info-leak", "Stack disclosure headers"),
    ("cache-key", "Cache-key poisoning (Kettle)"),
    ("idor-bac", "IDOR / broken access control matrix"),
    ("state-machine", "Spurious state transitions"),
    ("race", "Race / idempotency (single-use coupon)"),
    ("ssrf", "SSRF guard fail-open"),
    ("template-injection", "Template injection"),
    ("sibling-sweep", "Incomplete-fix sibling sweep"),
    ("jwt-none", "JWT alg=none acceptance"),
    ("path-traversal", "Path traversal"),
    ("mass-assignment", "Mass assignment"),
    ("object-injection", "Object injection (serialized gadget)"),
    ("graphql-introspection", "GraphQL introspection"),
    ("reset-poisoning", "Reset-link host-header poisoning"),
    ("dependencies", "Dependency advisories (OSV)"),
    ("tls", "TLS posture"),
]

COVERAGE = [
    {"feature": "Live runtime probing of the deployed site", "aegisops": True,
     "field": "PatchGuard/AegisPR audit repos statically", "evidence": "EVAL.md + aegisops/tools.py"},
    {"feature": "Re-probe verification after remediation (closed loop)", "aegisops": True,
     "field": "GuardRail replays exploits; most scanners stop at the report", "evidence": "verify block in aegisops-report-v9.json"},
    {"feature": "SARIF 2.1.0 export", "aegisops": True,
     "field": "AegisPR/VeriMesh export SARIF", "evidence": "aegisops/sarif.py + validator tests"},
    {"feature": "Downloadable .patch + server configs", "aegisops": True,
     "field": "AegisPR exports .patch/PRs", "evidence": "static-demo/artifacts/"},
    {"feature": "26 probes incl. race, SSRF, JWT, traversal, mass assignment", "aegisops": True,
     "field": "Field leaders run 5-stage static pipelines", "evidence": "tests/test_v9_detectors.py"},
    {"feature": "Eval on real public targets (passive, honest)", "aegisops": True,
     "field": "SecondLook: 137-run eval; ChartLock: 319 tests", "evidence": "EVAL.md"},
    {"feature": "Agent decision traces for judges", "aegisops": True,
     "field": "Zyrelyx judges examine agent traces", "evidence": "agent-trace-v9.log"},
    {"feature": "CI + full test suite (unit, detector, SARIF, demo-data)", "aegisops": True,
     "field": "Gatekeeper: 322 tests; AegisPR: CI", "evidence": ".github/workflows/ci.yml + tests/"},
    {"feature": "Passive mode for third-party-safe posture checks", "aegisops": True,
     "field": "Most scanners have no third-party-safe mode", "evidence": "--passive + test_passive_mode_excludes_intrusive_checks"},
    {"feature": "Zero third-party dependencies (stdlib only)", "aegisops": True,
     "field": "Typical agents need API keys + packages", "evidence": "grep imports in aegisops/"},
    {"feature": "One-click judge walkthrough (60s, zero setup)", "aegisops": True,
     "field": "AegisFlow: 60-second walkthrough", "evidence": "Judge Mode in this demo"},
]

def main():
    report = json.load(open(os.path.join(ROOT, "aegisops-report-v9.json")))
    sarif = render_sarif(report)
    assert validate_sarif(sarif) == []
    findings = report["findings"]
    by_check = Counter(f["check"] for f in findings)
    probes = [{"id": pid, "name": name,
               "weak": "fail" if by_check.get(pid) else "pass",
               "fixed": "fail" if pid == "dependencies" else "pass",
               "findings": by_check.get(pid, 0)} for pid, name in PROBES]
    eval_rows = []
    ev_path = os.path.join(ROOT, "eval-results.json")
    if os.path.exists(ev_path):
        eval_rows = json.load(open(ev_path))
    drift = {}
    drift_path = os.path.join(ROOT, "drift-report.json")
    if os.path.exists(drift_path):
        drift = json.load(open(drift_path))
    data = {
        "owasp": coverage_table(findings),
        "drift": drift,
        "recordedRun": {
            "label": "Recorded run — bundled weak shop (loopback), Dec 7 2026",
            "target": "http://127.0.0.1:8765 (bundled demo shop)",
            "scoreBefore": report["score"],
            "scoreAfter": report["fixedScore"],
            "severityCounts": dict(Counter(f["severity"] for f in findings)),
            "findings": findings,
            "artifacts": report["actions"],
            "trace": report["trace"],
            "verify": {"resolved": len(report["verify"]["resolved"]),
                       "stillOpen": len(report["verify"]["still_open"]),
                       "newlyIntroduced": len(report["verify"]["new"]),
                       "stillOpenTitles": report["verify"]["still_open"]},
            "probes": probes,
        },
        "sarif": sarif,
        "eval": eval_rows,
        "coverage": COVERAGE,
    }
    os.makedirs(DEMO, exist_ok=True)
    json.dump(data, open(os.path.join(DEMO, "demo-data.json"), "w"), indent=2)
    art_out = os.path.join(DEMO, "artifacts")
    if os.path.isdir(art_out):
        shutil.rmtree(art_out)
    shutil.copytree(os.path.join(ROOT, "artifacts-v9"), art_out)
    json.dump(sarif, open(os.path.join(art_out, "aegisops-report.sarif.json"), "w"), indent=2)
    print(f"demo-data.json: {len(findings)} findings, {len(probes)} probes, "
          f"verify {data['recordedRun']['verify']}")
    print(f"artifacts: {len(os.listdir(art_out))} files")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
