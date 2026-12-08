"""v12 POST/JSON injection eval: weak-fire / fixed-silent proof.

Spins demo/weak_post_app.py in weak and fixed modes on loopback,
runs the v12 probes (sqli-post, nosqli) plus discovery, and writes
evaluation-v12/post-injection.json. Exits non-zero if the weak app
does not fire all three seeded classes or the fixed app fires any.
"""
import json, os, subprocess, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops import tools
from aegisops.discovery import discover_routes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def wait_up(port):
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
            return True
        except Exception:
            time.sleep(0.1)
    return False


def run_mode(mode, port):
    proc = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "demo", "weak_post_app.py"), mode, str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_up(port), f"{mode} app did not start"
        base = f"http://127.0.0.1:{port}"
        _s, _h, body = tools.http_get(base + "/")
        routes, _sources = discover_routes(base, body)
        findings = tools.check_sqli_post(base, routes) + tools.check_nosqli(base, routes)
        return {"mode": mode, "routes": routes,
                "findings": [{"check": f["check"], "severity": f["severity"],
                              "title": f["title"], "evidence": f["evidence"]}
                             for f in findings]}
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main():
    weak = run_mode("weak", 8891)
    fixed = run_mode("fixed", 8892)
    weak_titles = " | ".join(f["title"] for f in weak["findings"])
    checks = {
        "form_sqli_fired": any("POST body confirmed" in f["title"] and "/search" in f["title"]
                               and "form" in f["title"] for f in weak["findings"]),
        "json_sqli_fired": any("POST body confirmed" in f["title"] and "/api/search" in f["title"]
                               and "JSON" in f["title"] for f in weak["findings"]),
        "nosqli_fired": any(f["check"] == "nosqli" and f["severity"] == "critical"
                            for f in weak["findings"]),
        "fixed_silent": len(fixed["findings"]) == 0,
    }
    out = {"weak": weak, "fixed": fixed, "checks": checks,
           "passed": all(checks.values())}
    os.makedirs(os.path.join(ROOT, "evaluation-v12"), exist_ok=True)
    with open(os.path.join(ROOT, "evaluation-v12", "post-injection.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    print("weak findings:", len(weak["findings"]))
    for f in weak["findings"]:
        print(" ", f["severity"], f["title"])
    print("fixed findings:", len(fixed["findings"]))
    print("checks:", checks)
    print("PASSED" if out["passed"] else "FAILED")
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
