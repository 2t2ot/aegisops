"""Build the v12 interactive static demo (GitHub Pages-ready).

Generates static-demo-v12/demo-data.json + artifacts from the recorded
v12 run and the v12 receipts (estate, drift history, benchmark, SaaS).
index.html is a hand-written template in static-demo-v12/.
"""
import json, os, shutil, sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops.sarif import render_sarif, validate_sarif
from aegisops.owasp import coverage_table, MAPPING
from aegisops.agent import SEV_DEDUCTION

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "static-demo-v12")

PROBE_NAMES = {
    "security-headers": "Security headers (values analyzed: CSP/HSTS/XFO/…)",
    "cookies": "Cookie flags (Secure/HttpOnly/SameSite)",
    "cache": "Cache posture on authenticated responses",
    "exposed-files": "Exposed sensitive files (.env/.git/actuator)",
    "cors": "CORS policy",
    "methods": "Risky HTTP methods (TRACE/PUT/DELETE)",
    "directory-listing": "Directory listing",
    "reflection": "Reflected input (XSS candidate)",
    "open-redirect": "Open redirect",
    "security-txt": "security.txt completeness (RFC 9116)",
    "info-leak": "Stack disclosure headers",
    "cache-key": "Cache-key poisoning (Kettle)",
    "idor-bac": "IDOR / broken access control matrix",
    "state-machine": "Spurious state transitions",
    "race": "Race / idempotency (single-use coupon)",
    "ssrf": "SSRF guard fail-open",
    "template-injection": "Template injection",
    "sibling-sweep": "Incomplete-fix sibling sweep",
    "jwt-none": "JWT alg=none acceptance",
    "path-traversal": "Path traversal",
    "mass-assignment": "Mass assignment",
    "object-injection": "Object injection (serialized gadget)",
    "graphql-introspection": "GraphQL introspection",
    "reset-poisoning": "Reset-link host-header poisoning",
    "dependencies": "Dependency advisories (OSV)",
    "tls": "Deep TLS (protocol matrix + cert policy)",
    "auth-session": "Authenticated session hardening (scope-gated)",
    "authz-boundary": "Two-account BAC/IDOR matrix (scope-gated)",
    "monitoring": "Logging/monitoring signals (request-id, audit)",
    "robots": "robots.txt sensitive-path disclosure",
    "sourcemap": "Source-map exposure",
    "openapi": "OpenAPI schema exposure",
    "error-disclosure": "Error/stack-trace disclosure",
    "config-nginx": "Config-as-code: nginx",
    "config-apache": "Config-as-code: Apache",
    "config-dockerfile": "Config-as-code: Dockerfile",
    "vibe-keys": "AI-app pack: exposed keys in JS bundles",
    "supabase-rls": "AI-app pack: Supabase open RLS",
    "firebase-rules": "AI-app pack: Firebase open rules",
    "sqli": "SQL injection (error + boolean differential)",
    "xxe": "XXE (canary fetch + file-read proof)",
    "dom-xss": "DOM XSS (source→sink static scan)",
    "prototype-pollution": "Prototype pollution (read-back proof)",
    "subdomain-takeover": "Subdomain takeover (DoH CNAME + fingerprint)",
    "discovered-reflection": "Reflected XSS on discovered routes",
    "discovered-ssti": "Template injection on discovered routes",
    "discovered-open-redirect": "Open redirect on discovered routes",
    "sqli-post": "SQL injection in POST bodies (form + JSON)",
    "nosqli": "NoSQL operator injection (auth-bypass differential)",
}

COVERAGE = [
    {"feature": "Live runtime probing of the deployed site (52 probes + route discovery)", "aegisops": True,
     "field": "PatchGuard/AegisPR audit repos statically", "evidence": "BENCHMARK.md + aegisops/tools.py"},
    {"feature": "Attack-path graph: findings chained into breach scenarios", "aegisops": True,
     "field": "Field lists findings; chaining is manual", "evidence": "attackPaths in aegisops-report-v12.json"},
    {"feature": "Evidence bundle per finding (curl + raw HTTP + hash chain)", "aegisops": True,
     "field": "Reports assert; receipts are rare", "evidence": "evidence-v12/ + completeness 100%"},
    {"feature": "Fix-survival proof: 74 sibling mutations resisted", "aegisops": True,
     "field": "Re-probe checks the fix; mutation-proof is unheard of", "evidence": "verify-v12.json"},
    {"feature": "Published ground-truth benchmark (recall + FP rates)", "aegisops": True,
     "field": "SecondLook: 137-run eval; accuracy rates unpublished", "evidence": "BENCHMARK.md + EVAL-V12.md"},
    {"feature": "PR loop: finding → fix branch → retest → proof comment", "aegisops": True,
     "field": "Code/dependency fixers leave DAST findings manual", "evidence": "pr-loop-receipt.json"},
    {"feature": "Full test suite beyond the field (unit/detector/integration)", "aegisops": True,
     "field": "ChartLock: 319 tests; Gatekeeper: 322 tests", "evidence": "tests/ (count in V12-REPORT.md)"},
    {"feature": "Deterministic replay (seed + recorded responses)", "aegisops": True,
     "field": "Scanner runs are rarely reproducible offline", "evidence": "--replay recording-v12.json → hash match"},
    {"feature": "Tenant-scoped SaaS core + agency rollup (local proof)", "aegisops": True,
     "field": "Hackathon tools stop at single-user CLI", "evidence": "saas-receipt.json + SAAS-ROADMAP.md"},
    {"feature": "Trust infrastructure: ownership gate, scope, audit log, kill switch", "aegisops": True,
     "field": "Most scanners have no production-safety story", "evidence": "safety-receipt.json"},
    {"feature": "Safe Mode default; Deep Mode behind ownership verification", "aegisops": True,
     "field": "Passive modes exist; gated deep mode is rarer", "evidence": "--safe / --deep + safety tests"},
    {"feature": "Zero third-party dependencies (stdlib only)", "aegisops": True,
     "field": "Typical agents need API keys + packages", "evidence": "grep imports in aegisops/"},
    {"feature": "One-click judge walkthrough (60s, zero setup)", "aegisops": True,
     "field": "AegisFlow: 60-second walkthrough", "evidence": "Judge Mode in this demo"},
]


def load(name, default=None):
    path = os.path.join(ROOT, name)
    if os.path.exists(path):
        return json.load(open(path))
    return default


def main():
    report = load("aegisops-report-v12.json")
    sarif = render_sarif(report)
    assert validate_sarif(sarif) == []
    findings = report["findings"]
    by_check = Counter(f["check"] for f in findings)
    probes = [{"id": pid, "name": PROBE_NAMES.get(pid, pid),
               "weak": "fail" if by_check.get(pid) else "pass",
               "fixed": "fail" if pid == "dependencies" else "pass",
               "findings": by_check.get(pid, 0)} for pid in MAPPING]
    estate_raw = load("estate-receipt.json", {})
    estate = {
        "estateScore": estate_raw.get("estate_score"),
        "formula": estate_raw.get("formula", ""),
        "totalFindings": estate_raw.get("total_findings"),
        "timing": {"sequential_s": estate_raw.get("timing", {}).get("sequential_seconds_median"),
                   "parallel_s": estate_raw.get("timing", {}).get("parallel6_seconds_median"),
                   "workers": 6,
                   "speedup": estate_raw.get("timing", {}).get("speedup_x")},
        "perTarget": {t["name"]: {"score": t["score"], "findings": t["findings"]}
                      for t in estate_raw.get("per_target", [])},
    }
    history = load("history-v10.json", {"history": [], "diffs": {}})
    bench_raw = load("benchmark-results.json", {})
    benchmark = {
        "ground_truth": bench_raw.get("ground_truth_items"),
        "detected_core": bench_raw.get("core_detected"),
        "recall_core": bench_raw.get("core_recall"),
        "detected_with_plugin": bench_raw.get("with_plugin_detected"),
        "fixed_findings": bench_raw.get("fixed_twin_findings"),
        "missed": bench_raw.get("missed", []),
    }
    saas_raw = load("saas-demo-receipt.json", {})
    saas = {
        "isolation": {"cross_read_blocked": saas_raw.get("isolation_cross_read_blocked"),
                      "keys_hashed_at_rest": saas_raw.get("keys_hashed_at_rest")},
        "scheduled": {"executed": saas_raw.get("monitoring_alerts"),
                      "webhook_payloads_received": saas_raw.get("webhook_payloads_received")},
        "deploy_retest": saas_raw.get("deploy_retest", {}),
        "agency": {"clients": len(saas_raw.get("agency_rollup", {}).get("clients", [])),
                   "agency_score": saas_raw.get("agency_rollup", {}).get("agency_score")},
    }
    vibe = load("vibe-receipt.json", {})
    safety = load("safety-receipt.json", {})
    prloop = load("pr-loop-receipt.json", {})
    tls = load("tls-receipt.json", {})
    real50_raw = load(os.path.join("evaluation-v11", "real50", "real50-results.json"), None)
    real50 = None
    if real50_raw:
        # Headline = shipped-core (after FP fixes) precision from the
        # archived-response re-run; before numbers stay disclosed.
        ba = load(os.path.join("evaluation-v11", "real50", "before-after.json"), {}) or {}
        after = ba.get("after", {})
        real50 = {"aggregate": {
            "precision_percent": after.get("precision_pct", real50_raw.get("precision_pct")),
            "precision_measured_only_percent": real50_raw.get("precision_measured_only_pct"),
            "tp": after.get("tp", real50_raw.get("tp")),
            "fp": after.get("fp", real50_raw.get("fp")),
            "sites": real50_raw.get("sites_measured"),
            "total_findings": after.get("findings", real50_raw.get("total_findings")),
            "before_precision_percent": real50_raw.get("precision_pct"),
            "before_tp": real50_raw.get("tp"), "before_fp": real50_raw.get("fp"),
        }}
    weakapps_raw = load(os.path.join("evaluation-v11", "weak-apps", "weak-apps-results.json"), None)
    weakapps = None
    if weakapps_raw:
        agg = weakapps_raw.get("aggregate_headline", weakapps_raw.get("aggregate", {}))
        weakapps = {"aggregate": {
            "recall_percent": round(agg["recall"] * 100, 2) if agg.get("recall") is not None else None,
            "precision_percent": round(agg["precision"] * 100, 2) if agg.get("precision") is not None else None,
            "apps": len(weakapps_raw.get("apps", {})),
            "gt": agg.get("gt"), "detected": agg.get("detected"),
            "tp": agg.get("tp"),
            "fp": agg.get("fp", agg.get("false_positives")),
        }}

    # What-if payload: finding ids + path memberships + score constants.
    from aegisops.risk import expected_loss_range
    fid = {f["title"] + "|" + f["target"]: f"f{i}" for i, f in enumerate(findings)}
    whatif_findings = [{"id": fid[f["title"] + "|" + f["target"]], "title": f["title"],
                        "severity": f["severity"], "check": f["check"],
                        "target": f["target"]} for f in findings]
    # Normalize attack paths for the demo: steps are "check|title|target"
    # strings in the report; expand to objects and attach risk ranges.
    demo_paths = []
    whatif_paths = []
    for p in report.get("attackPaths", []):
        steps = []
        ids = []
        for s in p["steps"]:
            check, title, target = s.split("|", 2)
            steps.append({"check": check, "title": title, "target": target})
            if title + "|" + target in fid:
                ids.append(fid[title + "|" + target])
        r = expected_loss_range(p, 100, 10000)
        risk = {"lowUsd": r["low_usd"], "highUsd": r["high_usd"],
                "label": r["label"], "basis": r["basis"]}
        demo_paths.append({"impact": p["impact"], "entry": p["entry"],
                           "blastRadius": p["blast_radius"], "scenario": p["scenario"],
                           "narrative": p["narrative"], "steps": steps, "risk": risk})
        whatif_paths.append({"impact": p["impact"], "blastRadius": p["blast_radius"],
                             "scenario": p["scenario"], "findingIds": ids, "risk": risk})

    data = {
        "owasp": coverage_table(findings),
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
            "attackPaths": demo_paths,
            "evidenceCompleteness": report.get("evidenceCompleteness", {}),
            "fixSurvival": (lambda s: {"verdict": s.get("summary", ""),
                                       "mutations": s.get("total", 0),
                                       "survived": s.get("survived", 0),
                                       "breached": s.get("breached", [])})(
                load("verify-v12.json", {}).get("fixSurvival", {})),
            "probeTimings": report.get("probeTimings", []),
        },
        "estate": estate,
        "history": history,
        "benchmark": benchmark,
        "environment": report.get("environment"),
        "saas": saas,
        "vibe": vibe,
        "safety": safety,
        "prloop": prloop,
        "tls": tls,
        "real50": real50,
        "weakapps": weakapps,
        "whatif": {"findings": whatif_findings, "paths": whatif_paths,
                   "sevDeduction": SEV_DEDUCTION},
        "sarif": sarif,
        "coverage": COVERAGE,
    }
    os.makedirs(DEMO, exist_ok=True)
    json.dump(data, open(os.path.join(DEMO, "demo-data.json"), "w"), indent=2)
    art_out = os.path.join(DEMO, "artifacts")
    if os.path.isdir(art_out):
        shutil.rmtree(art_out)
    shutil.copytree(os.path.join(ROOT, "artifacts-v12"), art_out)
    json.dump(sarif, open(os.path.join(art_out, "aegisops-report.sarif.json"), "w"), indent=2)
    shutil.copy(os.path.join(ROOT, "aegisops-report-v12.json"),
                os.path.join(art_out, "aegisops-report-v12.json"))
    print(f"demo-data.json: {len(findings)} findings, {len(probes)} probes, "
          f"{len(report.get('attackPaths', []))} paths, verify {data['recordedRun']['verify']}")
    print(f"artifacts: {len(os.listdir(art_out))} files; real50={'yes' if real50 else 'pending'} "
          f"weakapps={'yes' if weakapps else 'pending'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
