"""Seeded-mutation recall (round 5). Local copies only; mutated
copies are deleted, never published. Plant: neutralize an existing
ownership check (principal reference -> attacker-controlled query,
403 -> 404) on an endpoint the frozen reader suppressed for
ownership, then check the reader surfaces it as a candidate.
This measures seeded recall on realistic structure, NOT real-world
recall. Aggregate output only; repo names stay in raw/ (gitignored).
"""
import json, os, re, shutil, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from aegisops import idor

REPOS = [  # zero-candidate held-out repos with readable endpoints
    "mzubair481/express-boilerplate", "Hazrat-Ali9/Mobile-Backend",
    "Hazrat-Ali9/Google-Drive-Backend", "nemo-crypto/express",
    "ecitlm/Node-SpliderApi",
    "iolufemi/Express-REST-API-and-MCP-Server-Framework",
    "ankurdotio/testdog", "auth0-samples/auth0-express-api-samples",
    "mariosknl/ProShop", "japananh/node-express-postgres-boilerplate",
    "mongodb-developer/mern-stack-example",
    "didinj/node-express-postgresql-sequelize",
]
WORK = os.path.join(os.path.dirname(__file__), "work")
RAW = os.path.join(os.path.dirname(__file__), "raw")


def clone(repo):
    d = os.path.join(WORK, repo.replace("/", "_"))
    if os.path.isdir(d):
        return d
    r = subprocess.run(["git", "clone", "--depth", "1", "-q",
                        "https://github.com/%s.git" % repo, d],
                       capture_output=True, text=True, timeout=180)
    return d if r.returncode == 0 else None


def category(path):
    p = path.lower()
    if "service" in p: return "service-layer"
    if "controller" in p: return "controller"
    return "handler-inline"


def main():
    os.makedirs(WORK, exist_ok=True); os.makedirs(RAW, exist_ok=True)
    rows = []
    for repo in REPOS:
        d = clone(repo)
        if not d:
            rows.append({"repo": repo, "outcome": "clone-failed"}); continue
        try:
            eps = idor.read_express_code(d)
            cands, supp = idor.static_candidates(eps)
            # Plantable: any readable object endpoint whose handler
            # carries an ownership check, whether or not the reader
            # recognized its auth middleware (auth-name blind spots
            # are a measured miss category, not an exclusion).
            plantable = [e for e in eps if e.is_object_endpoint
                         and e.has_ownership_check]
            if not plantable:
                rows.append({"repo": repo, "outcome": "no-plantable",
                             "endpoints": len(eps),
                             "candidates": len(cands),
                             "suppressed": len(supp)})
                continue
            e = plantable[0]
            # locate file holding the ownership check: handler file
            # first, else any file whose function index body matches
            target = None
            for root, dirs, files in os.walk(d):
                dirs[:] = [x for x in dirs if x not in
                           ("node_modules", ".git", "dist", "build")]
                for fn in files:
                    if fn.endswith((".js", ".ts", ".mjs", ".cjs")):
                        p = os.path.join(root, fn)
                        t = open(p, encoding="utf-8",
                                 errors="replace").read()
                        if idor._OWNERSHIP_RE.search(t) and (
                                e.handler_name and e.handler_name in t
                                or os.path.relpath(p, d) == e.file):
                            target = (p, t); break
                if target: break
            if not target:
                rows.append({"repo": repo, "outcome": "plant-locate-failed",
                             "endpoint": e.method + " " + e.path})
                continue
            p, t = target
            mutated = t.replace("req.user", "req.query") \
                       .replace("loggedUser", "req.query") \
                       .replace("currentUser", "req.query") \
                       .replace("status(403)", "status(404)")
            if mutated == t:
                rows.append({"repo": repo, "outcome": "plant-noop"})
                continue
            open(p, "w").write(mutated)
            try:
                eps2 = idor.read_express_code(d)
                c2, s2 = idor.static_candidates(eps2)
                found = any(x.method == e.method and x.path == e.path
                            and x.file == e.file for x in c2)
                miss = ""
                if not found:
                    if not e.has_auth:
                        miss = "auth-middleware-not-recognized"
                    elif any(x.method == e.method and x.path == e.path
                             and x.file == e.file for x in s2):
                        miss = "still-suppressed"
                    else:
                        miss = "route-not-surfaced"
                rows.append({"repo": repo, "outcome": "planted",
                             "endpoint": e.method + " " + e.path,
                             "category": category(os.path.relpath(p, d)),
                             "auth_recognized": e.has_auth,
                             "found": found, "miss_reason": miss})
            finally:
                open(p, "w").write(t)  # restore; copy deleted below
        finally:
            shutil.rmtree(d, ignore_errors=True)
    json.dump(rows, open(os.path.join(RAW, "run.json"), "w"), indent=1)
    planted = [r for r in rows if r["outcome"] == "planted"]
    found = [r for r in planted if r["found"]]
    print(json.dumps(rows, indent=1))
    print("planted %d found %d" % (len(planted), len(found)))


if __name__ == "__main__":
    main()


def idiom_plants():
    """Plant B: inject a known-vulnerable object route into a local
    copy, once with the repo's own most-common auth-middleware name
    and once with canonical requireAuth. Ownership-removal plants
    were 0/12 plantable (no readable ownership check on any object
    endpoint), so surfacing is measured by idiom injection instead.
    """
    from collections import Counter
    rows = []
    for repo in REPOS:
        d = clone(repo)
        if not d:
            rows.append({"repo": repo, "outcome": "clone-failed"})
            continue
        try:
            eps = idor.read_express_code(d)
            obj = [e for e in eps if e.is_object_endpoint]
            mw = Counter(m for e in obj for m in e.middleware)
            if not obj or not mw:
                rows.append({"repo": repo, "outcome": "no-object-route",
                             "endpoints": len(eps)})
                continue
            idiom = mw.most_common(1)[0][0]
            host = obj[0]
            path = os.path.join(d, host.file)
            orig = open(path, encoding="utf-8", errors="replace").read()
            for variant, name in (("repo-idiom", idiom),
                                  ("canonical", "requireAuth")):
                plant = ("\nrouter.get('/aegisops-seeded-%s/:id', %s, "
                         "async (req, res) => { const o = await "
                         "Thing.findById(req.params.id); "
                         "res.json(o); });\n" % (variant, name))
                open(path, "w").write(orig + plant)
                try:
                    c2, s2 = idor.static_candidates(
                        idor.read_express_code(d))
                    found = any("aegisops-seeded" in x.path for x in c2)
                    rows.append({"repo": repo, "outcome": "planted",
                                 "variant": variant, "auth_name": name,
                                 "found": found})
                finally:
                    open(path, "w").write(orig)
        finally:
            shutil.rmtree(d, ignore_errors=True)
    json.dump(rows, open(os.path.join(RAW, "idiom.json"), "w"), indent=1)
    for v in ("repo-idiom", "canonical"):
        p = [r for r in rows if r.get("variant") == v]
        print(v, "found", sum(r["found"] for r in p), "/", len(p))
    print(json.dumps(rows, indent=1))
