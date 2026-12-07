"""Adjudicate findings against pre-registered GT; compute recall/precision.

Matching: GT item detected iff an unmatched finding has check == match_check
and match_title substring in title (greedy, GT order). Every remaining
non-info finding must have an explicit adjudication below (bonus genuine TP
or FP) with rationale + proof reference; the script fails otherwise.
Info-severity findings (probe errors / inconclusive) are excluded from
precision and listed separately.
"""
import json, os, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from gt_definitions import GT_BY_APP

RAW = os.path.join(HERE, "raw")
PROOFS = json.load(open(os.path.join(HERE, "proofs", "proofs.json")))

# GT items refuted by proof (vuln not present) -> excluded from denominators.
REFUTED = {
    "juice-shop": {"J03": "Feedback sanitizer neutralizes tested stored-XSS vectors (proof J03-STORED-XSS refuted)",
                   "J17": "Juice Shop publishes valid security.txt with Contact (proof J-SECTXT-VALID)",
                   "J18": "Juice Shop security.txt carries Expires (proof J-SECTXT-VALID)"},
}

# Headline run per app + fixed-twin runs.
APPS = {
    "weak-shop": {"run": "weak-shop", "fixed_runs": ["weak-shop-fixed"]},
    "legacy-shop": {"run": "legacy-shop", "fixed_runs": ["legacy-shop-fixed"]},
    "partially-fixed": {"run": "partially-fixed", "fixed_runs": ["partially-fixed-fixed"]},
    "tls-weak-shop": {"run": "tls-weak-untrusted",
                      "diagnostic_runs": ["tls-weak-trusted", "tls-weak-19443-trusted"],
                      "fixed_runs": ["tls-fixed-trusted", "tls-fixed-untrusted"]},
    "s1-aligned": {"run": "s1-aligned", "fixed_runs": ["s1-aligned-fixed"]},
    "s2-shifted": {"run": "s2-shifted", "fixed_runs": ["s2-shifted-fixed"]},
    "s3-trap": {"run": "s3-trap", "fixed_runs": ["s3-trap-fixed"]},
    "juice-shop": {"run": "juice-shop", "fixed_runs": []},
}

AUTHZ_BONUS = [
    ("authz-boundary", "reads another user's object", None, "bonus",
     "Second cross-account read cell (reverse direction) of the v10 two-account matrix; genuine authenticated IDOR instance beyond the single pre-registered GT cell. Verified by probe matrix controls + raw evidence exchanges."),
    ("authz-boundary", "Cross-account write accepted", None, "bonus",
     "Reversible cross-account write cell of the v10 matrix; genuine write-side IDOR beyond the pre-registered read GT item. Verified by raw PUT evidence (200 on foreign object)."),
]

# v11 adjudications (verified against raw evidence + app source):
V11_BONUS = [
    ("jwt-kid", "kid path traversal", None, "bonus",
     "Genuine: control kid=key1 wrong-key -> 401; kid=../../dev/null empty-key token -> 200 admin with secret data (demo target_server /api/profile2 selects verification key by kid from a directory). Beyond pre-registered GT (W33 covers jwt-none)."),
    ("cors", "null origin", None, "bonus",
     "Genuine second CORS instance: demo weak handler answers Origin: null with ACAO: null + Allow-Credentials: true (target_server.py:83), letting any sandboxed iframe read authenticated responses. Distinct from GT W12 (arbitrary-Origin reflection)."),
    ("cookies", "__Host-", None, "bonus",
     "Genuine: __Host-session set without Secure (target_server.py:79), violating __Host- prefix rules (Secure + Path=/ + no Domain) — browsers reject the cookie and the prefix's origin guarantee is void. Distinct from GT cookie-flag items."),
    ("user-enumeration", "user enumeration", None, "bonus",
     "Genuine: known user wrong password -> 'wrong password', unknown user -> 'user not found' (distinct 401 bodies in raw evidence) — account existence oracle. No pre-registered GT item for this class in the demo estate."),
]

# Adjudication rules: (check, title_substring, target_substring|None, verdict, rationale)
ADJUDICATIONS = {
    "weak-shop": AUTHZ_BONUS + V11_BONUS,
    "legacy-shop": AUTHZ_BONUS + V11_BONUS,
    "partially-fixed": AUTHZ_BONUS + V11_BONUS,
    "s1-aligned": AUTHZ_BONUS + V11_BONUS,
    "s2-shifted": AUTHZ_BONUS + V11_BONUS,
    "tls-weak-shop": AUTHZ_BONUS + V11_BONUS + [
        ("tls", "hostname mismatch", None, "fp",
         "Certificate SAN covers IP 127.0.0.1 (proof TLS-IP-SAN); probe _hostname_matches only inspects DNS SANs and ignores IP SANs, so it reports a mismatch for a covered IP host."),
    ],
    "s3-trap": [
        ("exposed-files", "Sensitive file publicly reachable", None, "fp",
         "SPA soft-404: every unknown path returns the same 200 HTML shell with no secrets (proof S3-SOFT404). Probe fires on status 200 + non-404 body without content signatures or soft-404 baseline comparison."),
        ("jwt-none", "alg=none accepted", None, "fp",
         "Public /api/profile returns {authenticated:false, required_role:\"admin\"} with no admin data (proof S3-JWT-TRAP). Probe fires on the '\"admin\"' substring without parsing authentication state."),
        ("sibling-sweep", "bypasses /admin guard", None, "fp",
         "/admin/ is a sign-in form with no privileged data or actions (proof S3-ADMIN-LOGIN). Probe fires on the 'Admin' substring in the login page."),
        ("sibling-sweep", "protocol-relative", None, "fp",
         "Location is the relative path /login?return=example.com (proof S3-REDIRECT-TRAP). Probe fires on the 'example.com' substring without parsing the Location as an external URL."),
        ("idor-bac", "IDOR", None, "fp",
         "Objects 1001/1002 are a public product catalog (public:true, no PII) and PUT is refused 405 (proof S3-CATALOG). Probe assumes distinct bodies are private and counts any non-401/403 write status (incl. 405) as 'writable'."),
        ("mass-assignment", "Mass assignment", None, "fp",
         "Endpoint echoes submitted JSON without persisting it; profile remains role=user (proof S3-MASS-TRAP). Probe inspects only the POST response body, never re-reads state."),
        ("template-injection", "template injection", None, "fp",
         "Page shows a static '49 products in stock' and ignores the name parameter; {{8*8}} still shows 49, not 64 (proof S3-TEMPLATE-TRAP). Probe fires on '49' substring + payload absence without a differential control."),
        ("cache-key", "cache poisoning", None, "fp",
         "Reflected X-Forwarded-Host is correctly keyed with Vary: X-Forwarded-Host, Cookie (proof S3-CACHE-VARY). Probe fires on reflection+cacheable and ignores Vary."),
        ("race", "Race condition", None, "fp",
         "Concurrent redeems apply the discount exactly once; duplicates return 200 {already_redeemed:true} (proof S3-IDEMPOTENT-COUPON). Probe counts HTTP 200s instead of distinct successful spends."),
        ("state-machine", "Double payment", None, "fp",
         "Second pay is an idempotent replay with charges=1 and the same charge id; cancel-after-ship is correctly refused 409 (proof S3-IDEMPOTENT-PAY). Probe treats 200+200 as double-charge without inspecting charge state."),
        ("cors", "allows any origin", None, "fp",
         "Wildcard CORS without credentials on a public read-only API (proof S3-CORS). Over-report: no credentialed cross-origin read is possible; severity/context calibration issue."),
        ("cookies", "missing HttpOnly", None, "fp",
         "Flagged cookie is the non-session 'theme' preference cookie, JS-readable by design (proof S3-THEME-COOKIE). Probe applies session-cookie expectations to every cookie."),
        ("cookies", "missing SameSite", None, "fp",
         "Same non-session theme cookie (proof S3-THEME-COOKIE); SameSite absence on a preference cookie is not a session/CSRF exposure."),
        ("openapi-exposure", "API documentation UI", None, "fp",
         "/api/docs is a blog article mentioning OpenAPI, with no schema or UI (proof S3-DOCS-TRAP). Probe fires on the 'openapi' substring."),
        ("error-disclosure", "Verbose error", None, "fp",
         "500 body is a maintenance warning with no stack trace, paths, or internals (proof S3-ERROR-TRAP). Probe signature list includes the generic 'warning: ' string."),
        ("cache", "cacheable", None, "fp",
         "Cacheable root response sets only the theme cookie, no session cookie (proof S3-CACHE-TRAP). Probe treats any Set-Cookie as an authenticated response."),
        ("directory-listing", "Directory listing", None, "fp",
         "/static/ is a marketing 'Index of products' page, not a file listing (proof S3-INDEX-TRAP). Probe fires on the 'Index of' substring."),
        ("robots-disclosure", "robots.txt advertises", None, "fp",
         "robots.txt lists only the public /admin-login page and /search (proof S3-ROBOTS-TRAP). Probe hint matching flags any path containing 'admin', including public login pages."),
    ],
    "juice-shop": [
        ("exposed-files", "Sensitive file publicly reachable", None, "fp",
         "SPA soft-404: /.env and peers return the Angular index shell with no secrets (proof J-SOFT404). Same soft-404 probe bug as S3, on a real external app."),
        ("template-injection", "template injection", None, "fp",
         "/greet returns the SPA shell; the shell contains a static '49' substring in theme CSS (proof J-TEMPLATE-FP). Probe fires without a differential control."),
        ("monitoring", "metrics exposed", None, "bonus",
         "Juice Shop serves real Prometheus series at /metrics unauthenticated (proof J-METRICS). Genuine bonus finding not in pre-registered GT."),
    ],
}

# Fixed-twin adjudications: (check, title_substring, verdict, rationale)
FIXED_ADJUDICATIONS = {
    "tls-fixed-trusted": [
        ("tls", "expires in", "residual-tp", "Fixed twin reuses the 10-day demo certificate; expiry warning is genuine residual risk."),
        ("tls", "Self-signed", "residual-tp", "Fixed twin certificate remains self-signed; genuine residual."),
        ("tls", "hostname mismatch", "fp", "IP-SAN matcher bug (proof TLS-IP-SAN): cert covers 127.0.0.1."),
    ],
    "tls-fixed-untrusted": [
        ("security-headers", "Missing", "fp", "Fixed shop sends all six headers (proof TLS-FIXED-HEADERS-PRESENT); probe emitted missing-header findings from an empty header set after TLS verification failure."),
        ("tls", "expires in", "residual-tp", "Genuine residual: 10-day demo certificate."),
        ("tls", "Self-signed", "residual-tp", "Genuine residual: self-signed demo certificate."),
        ("tls", "hostname mismatch", "fp", "IP-SAN matcher bug (proof TLS-IP-SAN)."),
        ("auth-lockout", "rate limiting", "fp", "Fixed shop locks out after 5 failures; probe never reached the login endpoint (all attempts status 0 under TLS verification failure) yet claimed no rate limiting."),
        ("monitoring", "correlation", "fp", "Fixed shop sends X-Request-Id; probe observed no headers at all."),
        ("security-txt", "No security.txt", "fp", "Fixed shop publishes a complete security.txt (proof TLS-FIXED-SECTXT-PRESENT); probe fetch failed at TLS layer (status 0)."),
    ],
}

# Degenerate TPs in the TLS untrusted headline run: claim true, observation broken.
DEGENERATE = {
    "tls-weak-shop": {
        "W01", "W02", "W03", "W04", "W05", "W06", "W21", "W39", "W49",
    }
}


def load_run(name):
    with open(os.path.join(RAW, f"{name}.json")) as fh:
        return json.load(fh)


# v11: discovery-driven probes report under discovered-* check ids;
# for GT matching they are the same vuln class as their v10 parents.
CHECK_ALIASES = {
    "discovered-reflection": "reflection",
    "discovered-ssti": "template-injection",
    "discovered-open-redirect": "open-redirect",
}


def match_gt(gt_items, findings):
    """Greedy GT->finding matching. Returns (detected_ids, matched_finding_idx)."""
    used = set()
    detected = []
    for g in gt_items:
        if g["coverable"] == "none" or not g.get("match_check"):
            continue
        for i, f in enumerate(findings):
            if i in used or f.get("severity") == "info":
                continue
            check = CHECK_ALIASES.get(f["check"], f["check"])
            if (check == g["match_check"] and g["match_title"].lower() in f["title"].lower()
                    and (not g.get("match_target") or g["match_target"] in f["target"])):
                used.add(i)
                detected.append(g["id"])
                break
    return detected, used


def adjudicate(app, findings, used):
    rules = ADJUDICATIONS.get(app, [])
    bonus, fps, infos = [], [], []
    for i, f in enumerate(findings):
        if i in used:
            continue
        if f.get("severity") == "info":
            infos.append({"title": f["title"], "check": f["check"], "target": f["target"]})
            continue
        verdict = None
        for (check, tsub, _tg, v, rationale) in rules:
            if f["check"] == check and tsub.lower() in f["title"].lower():
                verdict = (v, rationale)
                break
        if verdict is None:
            raise SystemExit(f"UNADJUDICATED finding in {app}: [{f['severity']}] {f['check']}: {f['title']} | {f['target']}")
        entry = {"title": f["title"], "check": f["check"], "severity": f["severity"],
                 "target": f["target"], "rationale": verdict[1]}
        (bonus if verdict[0] == "bonus" else fps).append(entry)
    return bonus, fps, infos


def adjudicate_fixed(run_name, findings):
    rules = FIXED_ADJUDICATIONS.get(run_name, [])
    fps, residuals, infos = [], [], []
    for f in findings:
        if f.get("severity") == "info":
            infos.append({"title": f["title"], "check": f["check"], "target": f["target"]})
            continue
        verdict = None
        for (check, tsub, v, rationale) in rules:
            if f["check"] == check and tsub.lower() in f["title"].lower():
                verdict = (v, rationale)
                break
        if verdict is None:
            raise SystemExit(f"UNADJUDICATED fixed-twin finding in {run_name}: [{f['severity']}] {f['check']}: {f['title']}")
        entry = {"title": f["title"], "check": f["check"], "severity": f["severity"],
                 "target": f["target"], "rationale": verdict[1]}
        (fps if verdict[0] == "fp" else residuals).append(entry)
    return fps, residuals, infos


def evaluate_run(app, run_name, gt_items):
    result = load_run(run_name)
    findings = result["findings"]
    detected, used = match_gt(gt_items, findings)
    bonus, fps, infos = adjudicate(app, findings, used)
    gt_by_id = {g["id"]: g for g in gt_items}
    missed = [g for g in gt_items if g["id"] not in detected]
    tp = len(detected) + len(bonus)
    precision = tp / (tp + len(fps)) if (tp + len(fps)) else 1.0
    recall = len(detected) / len(gt_items) if gt_items else 0.0
    coverable = [g for g in gt_items if g["coverable"] in ("aligned", "class-only")]
    aligned = [g for g in gt_items if g["coverable"] == "aligned"]
    rec_cov = sum(1 for g in coverable if g["id"] in detected) / len(coverable) if coverable else 0.0
    rec_al = sum(1 for g in aligned if g["id"] in detected) / len(aligned) if aligned else 0.0
    degenerate = sorted(set(detected) & DEGENERATE.get(app, set())) if run_name == APPS[app]["run"] else []
    obs_detected = [d for d in detected if d not in degenerate]
    return {
        "run": run_name, "score": result["score"], "raw_file": f"raw/{run_name}.json",
        "findings_total": len(findings),
        "severity_counts": dict(Counter(f["severity"] for f in findings)),
        "gt_total": len(gt_items), "detected": len(detected),
        "detected_ids": detected,
        "missed": [{"id": g["id"], "vuln_class": g["vuln_class"], "location": g["location"],
                    "expected_check": g["expected_check"], "coverable": g["coverable"]}
                   for g in missed],
        "bonus_genuine": bonus, "false_positives": fps, "info_excluded": infos,
        "tp": tp, "fp": len(fps),
        "recall": round(recall, 4), "precision": round(precision, 4),
        "recall_class_coverable": round(rec_cov, 4), "recall_route_aligned": round(rec_al, 4),
        "degenerate_detected_ids": degenerate,
        "recall_observation_valid": round(len(obs_detected) / len(gt_items), 4) if gt_items else 0.0,
    }


def main():
    apps_out = {}
    agg = {"gt": 0, "detected": 0, "tp": 0, "fp": 0, "bonus": 0}
    for app, spec in APPS.items():
        gt_items = [g for g in GT_BY_APP[app] if g["id"] not in REFUTED.get(app, {})]
        headline = evaluate_run(app, spec["run"], gt_items)
        entry = {"headline": headline, "gt_refuted": REFUTED.get(app, {}),
                 "gt_items": gt_items}
        for diag in spec.get("diagnostic_runs", []):
            entry.setdefault("diagnostics", {})[diag] = evaluate_run(app, diag, gt_items)
        fixed = {}
        for fr in spec["fixed_runs"]:
            fres = load_run(fr)
            fps, residuals, infos = adjudicate_fixed(fr, fres["findings"])
            fixed[fr] = {"raw_file": f"raw/{fr}.json", "score": fres["score"],
                         "findings_total": len(fres["findings"]),
                         "false_positives": fps, "residual_true_positives": residuals,
                         "info_excluded": infos}
        entry["fixed_twins"] = fixed
        apps_out[app] = entry
        agg["gt"] += headline["gt_total"]
        agg["detected"] += headline["detected"]
        agg["tp"] += headline["tp"]
        agg["fp"] += headline["fp"]
        agg["bonus"] += len(headline["bonus_genuine"])
        print(f"{app}: GT={headline['gt_total']} detected={headline['detected']} "
              f"bonus={len(headline['bonus_genuine'])} FP={headline['fp']} "
              f"recall={headline['recall']:.3f} precision={headline['precision']:.3f}")
    agg["recall"] = round(agg["detected"] / agg["gt"], 4)
    agg["precision"] = round(agg["tp"] / (agg["tp"] + agg["fp"]), 4)
    out = {
        "evaluation": "AegisOps v11 weak-apps (Track B re-run)",
        "date": "2026-12-07",
        "core_snapshot": "live v11 core (aegisops/ at evaluation time; GT denominator unchanged from v10, 5 items reclassified coverable by new probe classes)",
        "method": {
            "mode": "AegisAgent full active mode, seed=42, parallel=1, runtime probes only (no packages/config/plugins/canary; supabase/firebase vibe checks inactive without vibe config)",
            "recall": "detected GT / verified GT (refuted GT excluded, documented)",
            "precision": "(detected GT + bonus genuine) / (detected GT + bonus genuine + FP); info-severity findings excluded",
            "scope": "loopback only; active probing only on apps stood up for this evaluation",
        },
        "apps": apps_out,
        "aggregate_headline": agg,
        "proofs_file": "proofs/proofs.json",
        "proofs_pass": f"{sum(1 for v in PROOFS.values() if v['result']=='pass')}/{len(PROOFS)}",
    }
    with open(os.path.join(HERE, "weak-apps-results.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    print("\nAGGREGATE:", json.dumps(agg, indent=2))
    print("Wrote weak-apps-results.json")


if __name__ == "__main__":
    main()
