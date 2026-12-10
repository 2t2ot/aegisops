"""Ground-truth benchmark (v10): seeded estate with a published
ground-truth list. Detection table = detected/missed per seeded item,
plus false positives measured on the fixed twin. One honest miss is
seeded on purpose (Server banner: plugin-only) so recall is
falsifiable, not rigged. The arsenal pack (JWT kid traversal, login
user enumeration, CORS null-origin reflection, cookie-prefix rules)
closed the earlier user-enumeration miss with real probes.

Writes benchmark-results.json + benchmark/GROUND-TRUTH.md.
"""
import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from aegisops.agent import AegisAgent
from aegisops.authz import context_for_targets


def lab_agent(targets, packages=None, **kw):
    """Deep-mode agent for loopback lab targets with an explicit
    authorization context (v14 gate: default agents are passive, so
    the benchmark must authorize its own lab targets explicitly —
    the context is the authorization act, loopback-scoped)."""
    ctx = context_for_targets(targets, method="local-lab",
                              operator="benchmark", ownership_verified=True)
    return AegisAgent(targets, packages, mode="deep",
                      authorization_context=ctx, **kw)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {"username": "alice", "password": "wonderland",
        "other_user": {"username": "bob", "password": "builder"},
        "victim_marker": "alice@example.com"}

# (item, expected check, title keyword or None, seeded location)
GROUND_TRUTH = [
    ("Exposed /.env", "exposed-files", "/.env", "weak /.env"),
    ("Exposed /.git/config", "exposed-files", "/.git/config", "weak /.git/config"),
    ("Exposed /actuator/env", "exposed-files", "/actuator/env", "weak /actuator/env"),
    ("Exposed /server-status", "exposed-files", "/server-status", "weak /server-status"),
    ("Missing CSP", "security-headers", "Content-Security-Policy", "weak headers"),
    ("Missing HSTS", "security-headers", "Strict-Transport-Security", "weak headers"),
    ("Missing X-Frame-Options", "security-headers", "X-Frame-Options", "weak headers"),
    ("Missing X-Content-Type-Options", "security-headers", "X-Content-Type-Options", "weak headers"),
    ("Missing Referrer-Policy", "security-headers", "Referrer-Policy", "weak headers"),
    ("Missing Permissions-Policy", "security-headers", "Permissions-Policy", "weak headers"),
    ("Cookie missing HttpOnly", "cookies", "HttpOnly", "weak Set-Cookie"),
    ("Cookie missing SameSite", "cookies", "SameSite", "weak Set-Cookie"),
    ("Cacheable sensitive response", "cache", "cacheable", "weak Cache-Control"),
    ("Credentialed CORS wildcard", "cors", "credentials", "weak CORS"),
    ("TRACE enabled", "http-methods", "TRACE", "weak OPTIONS"),
    ("PUT enabled", "http-methods", "PUT", "weak OPTIONS"),
    ("Directory listing", "directory-listing", "listing", "weak /files/"),
    ("Reflected XSS", "reflection", "reflected", "weak /search"),
    ("Open redirect", "open-redirect", "redirect", "weak /go"),
    ("Cache-key poisoning (XFH)", "cache-key", "X-Forwarded-Host", "weak /"),
    ("Unauthenticated IDOR", "idor-bac", "IDOR", "weak /api/orders/{id}"),
    ("Double payment (state)", "state-machine", "Double payment", "weak /api/orders/{id}/pay"),
    ("Spurious transition (state)", "state-machine", "Spurious", "weak /api/orders/{id}/cancel"),
    ("Coupon race", "race", "Race condition", "weak /api/coupons/redeem"),
    ("SSRF internal read", "ssrf", "SSRF", "weak /fetch"),
    ("SSTI", "template-injection", "template injection", "weak /greet"),
    ("Admin guard sibling", "sibling-sweep", "/admin/", "weak /admin/"),
    ("Redirect guard sibling", "sibling-sweep", "Redirect guard", "weak /go"),
    ("JWT alg=none", "jwt-none", "alg=none", "weak /api/profile"),
    ("Path traversal", "path-traversal", "traversal", "weak /files"),
    ("Mass assignment", "mass-assignment", "Mass assignment", "weak /api/profile"),
    ("Object injection", "object-injection", "Object injection", "weak /api/import"),
    ("GraphQL introspection", "graphql-introspection", "GraphQL", "weak /graphql"),
    ("Reset host poisoning", "reset-poisoning", "reset", "weak /reset"),
    ("X-Powered-By leak", "info-leak", "X-Powered-By", "weak headers"),
    ("Incomplete security.txt", "security-txt", "security.txt", "weak /.well-known"),
    ("Metrics exposed", "monitoring", "metrics", "weak /metrics"),
    ("No request-id (logging signal)", "monitoring", "request-correlation", "weak headers"),
    ("Negative quantity accepted", "state-machine", "Negative quantity", "weak POST /api/orders"),
    ("Cacheable response without Vary", "cache-key", "Vary", "weak /"),
    ("Robots sensitive disallow", "robots-disclosure", "robots", "weak /robots.txt"),
    ("Source map exposed", "sourcemap-exposure", "Source map", "weak /static/app.js.map"),
    ("OpenAPI schema public", "openapi-exposure", "OpenAPI", "weak /openapi.json"),
    ("Error stack trace", "error-disclosure", "stack trace", "weak /boom"),
    ("Session fixation", "auth-session", "fixation", "weak /login"),
    ("Logout reuse", "auth-session", "Logout", "weak /logout"),
    ("Post-auth cookie flags", "auth-session", "cookie missing flags", "weak /login"),
    ("Cross-account read (BAC)", "authz-boundary", "reads another user's", "weak /api/orders/1001 as bob"),
    ("Cross-account write (BAC)", "authz-boundary", "Cross-account write", "weak PUT /api/orders/1002 as alice"),
    ("No login lockout", "auth-lockout", "rate limiting", "weak /login"),
    ("Vulnerable lodash", "dependencies", "lodash", "OSV lodash 4.17.20"),
    ("Vulnerable express", "dependencies", "express", "OSV express 4.17.1"),
    ("Dockerfile copies secrets", "config-dockerfile", "copies secrets", "demo/configs/Dockerfile"),
    ("Dockerfile runs as root", "config-dockerfile", "runs as root", "demo/configs/Dockerfile"),
    ("Dockerfile curl|sh", "config-dockerfile", "pipes remote script", "demo/configs/Dockerfile"),
    ("Dockerfile unpinned base", "config-dockerfile", "unpinned", "demo/configs/Dockerfile"),
    ("Server config: no sensitive-path deny", "exposed-files", "does not block", "demo/configs/*.conf"),
    ("Config CORS wildcard", "cors", "any origin (*)", "demo/configs/nginx.conf"),
    # Arsenal pack (full-arsenal directive): studied techniques as probes.
    ("JWT kid path traversal", "jwt-kid", "kid", "weak /api/profile2"),
    ("Login user enumeration", "user-enumeration", "enumeration", "weak /login distinct errors"),
    ("CORS null-origin reflection", "cors", "null origin", "weak CORS"),
    ("Cookie __Host- prefix violation", "cookies", "prefix", "weak Set-Cookie"),
    # Honest miss (seeded, expected NOT detected by core):
    ("Server banner version (MISS: plugin-only)", "server-banner", None, "weak Server header"),
]


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def detected(findings, check, keyword):
    if check is None:
        return False
    for f in findings:
        if f["check"] == check and (keyword is None or keyword.lower() in f["title"].lower()):
            return True
    return False


def main():
    weak = serve(WeakHandler, 8798)
    fixed = serve(FixedHandler, 8799)
    try:
        result = lab_agent(["http://127.0.0.1:8798"],
                            [("lodash", "4.17.20", "npm"), ("express", "4.17.1", "npm")],
                            auth=AUTH, config_dir=os.path.join(ROOT, "demo", "configs"),
                            log=lambda *_: None, seed=42).run()
        # Fresh weak state for the plugin run: the seed-pinned race
        # coupon is single-use module state consumed by the core run.
        import demo.target_server as _ts
        _ts.STATE["coupons"].clear()
        weak.shutdown(); weak.server_close()
        weak = serve(WeakHandler, 8798)
        plugin_result = lab_agent(["http://127.0.0.1:8798"],
                                   [("lodash", "4.17.20", "npm"), ("express", "4.17.1", "npm")],
                                   auth=AUTH, config_dir=os.path.join(ROOT, "demo", "configs"),
                                   plugins_dir=os.path.join(ROOT, "plugins"),
                                   log=lambda *_: None, seed=42).run()
        fixed_result = lab_agent(["http://127.0.0.1:8799"], auth=AUTH,
                                  config_dir=os.path.join(ROOT, "demo", "configs-fixed"),
                                  log=lambda *_: None, seed=42).run()
        rows = []
        for item, check, keyword, location in GROUND_TRUTH:
            hit = detected(result["findings"], check, keyword)
            hit_plugin = detected(plugin_result["findings"], check, keyword)
            rows.append({"item": item, "check": check, "location": location,
                         "detected": hit, "detected_with_plugin": hit_plugin})
        core_detected = sum(1 for r in rows if r["detected"])
        plugin_detected = sum(1 for r in rows if r["detected_with_plugin"])
        # False positives: findings on the fixed twin + weak findings that
        # match no ground-truth item (adjudicated in BENCHMARK.md).
        matched_titles = set()
        for item, check, keyword, _loc in GROUND_TRUTH:
            for f in result["findings"]:
                if check and f["check"] == check and (keyword is None or keyword.lower() in f["title"].lower()):
                    matched_titles.add(f["title"])
        unmatched = [f["title"] for f in result["findings"] if f["title"] not in matched_titles]
        out = {
            "ground_truth_items": len(rows),
            "core_detected": core_detected,
            "core_recall": round(core_detected / len(rows), 3),
            "with_plugin_detected": plugin_detected,
            "with_plugin_recall": round(plugin_detected / len(rows), 3),
            "missed": [r["item"] for r in rows if not r["detected"]],
            "fixed_twin_findings": len(fixed_result["findings"]),
            "fixed_twin_titles": [f["title"] for f in fixed_result["findings"]],
            "weak_findings": len(result["findings"]),
            "unmatched_findings": unmatched,
            "rows": rows,
        }
        with open(os.path.join(ROOT, "benchmark-results.json"), "w") as fh:
            json.dump(out, fh, indent=2)
        os.makedirs(os.path.join(ROOT, "benchmark"), exist_ok=True)
        lines = ["# Ground truth — seeded demo estate", "",
                 "Every item below is deliberately seeded in the weak estate",
                 "(`demo/target_server.py`, `demo/configs/`, OSV package pins).",
                 "One item (Server banner version) is seeded as an honest miss",
                 "for the core agent — it is covered only by the example plugin.", "",
                 "| # | Seeded item | Expected check | Location |", "|---:|---|---|---|"]
        for i, (item, check, _k, loc) in enumerate(GROUND_TRUTH, 1):
            lines.append(f"| {i} | {item} | {check or '— (no probe)'} | {loc} |")
        with open(os.path.join(ROOT, "benchmark", "GROUND-TRUTH.md"), "w") as fh:
            fh.write("\n".join(lines) + "\n")
        print("ground truth:", len(rows), "core detected:", core_detected,
              "recall:", out["core_recall"], "| with plugin:", plugin_detected)
        print("missed:", out["missed"])
        print("fixed twin findings (FP proof):", len(fixed_result["findings"]))
        print("unmatched weak findings:", unmatched)
    finally:
        weak.shutdown(); fixed.shutdown()


if __name__ == "__main__":
    main()
