#!/usr/bin/env python3
"""Real-repo measurement for AegisOps v16.2.0 (local labs only).

Serial per repo: shallow clone -> static (read_express_code + local Semgrep
rules) -> npm install (--ignore-scripts, serialized) -> boot on loopback with
scrubbed dummy env -> register two local accounts -> confirm_idor (GET only)
on top candidates -> delete clone. Raw small outputs under raw/<repo>/.
No external contact, no PRs/issues. See SELECTION.md (list fixed upfront).
"""
import hashlib, json, os, re, shutil, socket, subprocess, sys, time
import urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, REPO_ROOT)
from aegisops import idor  # noqa: E402

WORK = os.path.join(HERE, "work")
RAW = os.path.join(HERE, "raw")
REPOS = [
    "aichbauer/express-rest-api-boilerplate",
    "trulymittal/API-Authentication-NodeJs",
    "adnanrahic/securing-restful-apis-with-jwt",
    "dipakkr/node-auth",
    "MarkKhramko/nodejs-express-jwt",
    "davellanedam/node-express-mongodb-jwt-rest-api-skeleton",
    "CROSP/blog-api-nodejs-example",
    "fazt/mern-crud-auth",
    "TonyMckes/conduit-realworld-example-app",
    "fsojitra/Registration-Login-and-CRUD-Action-using-MERN-stack",
]
SEMGREP = os.path.expanduser("~/tools/bin/semgrep")
MARKER = "aegis-owner-marker-7f3d9c"

RULES = """rules:
  - id: aegis-param-object-lookup
    languages: [javascript, typescript]
    severity: WARNING
    message: Object fetched directly by req.params without visible ownership scope
    pattern-regex: '(findById|findOne|findUnique|findFirst|findByPk)\\s*\\([^)]*req\\.params'
  - id: aegis-param-in-where
    languages: [javascript, typescript]
    severity: WARNING
    message: req.params value used in a query where/id clause
    pattern-regex: '(where|_id|id)\\s*:\\s*req\\.params\\.'
  - id: aegis-params-destructure-lookup
    languages: [javascript, typescript]
    severity: INFO
    message: req.params destructured (object id source; check ownership scope manually)
    pattern-regex: 'const\\s*\\{[^}]*\\}\\s*=\\s*req\\.params'
"""


def slug(repo):
    return repo.replace("/", "__")


def scrub_env(port):
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.path.join(WORK, "home"),
        "PORT": str(port), "NODE_ENV": "development",
        # dummy app-required values only; no real secrets, loopback DB URLs
        "JWT_SECRET": "dummy-lab-jwt-secret", "SECRET": "dummy-lab-secret",
        "SESSION_SECRET": "dummy-lab-session", "JWT_EXPIRE": "1d",
        "JWT_EXPIRATION": "86400", "TOKEN_SECRET": "dummy-lab-token",
        "MONGO_URI": "mongodb://127.0.0.1:27017/aegis_lab",
        "MONGODB_URI": "mongodb://127.0.0.1:27017/aegis_lab",
        "MONGO_URL": "mongodb://127.0.0.1:27017/aegis_lab",
        "DATABASE_URL": "sqlite:./aegis_lab.sqlite",
        "DB_HOST": "127.0.0.1", "DB_PORT": "3306", "DB_USER": "lab",
        "DB_PASSWORD": "dummy-lab-pw", "DB_NAME": "aegis_lab",
        "DB_DIALECT": "sqlite", "DB_STORAGE": "./aegis_lab.sqlite",
        "REDIS_URL": "redis://127.0.0.1:6379",
        "CLIENT_URL": "http://127.0.0.1", "CORS_ORIGIN": "http://127.0.0.1",
    }


def run(cmd, cwd=None, env=None, timeout=300):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout,
                           capture_output=True, text=True)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        return -9, f"TIMEOUT after {timeout}s\n{(e.stdout or b'').decode('utf-8','replace') if isinstance(e.stdout,bytes) else (e.stdout or '')}"


def http(method, url, body=None, headers=None, timeout=8):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")[:4000]
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read().decode("utf-8", "replace")[:4000]
    except Exception as e:
        return 0, {}, f"{type(e).__name__}: {e}"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p


def find_app_dir(clone):
    """Shallowest package.json declaring express (prefer server/backend/api dirs)."""
    cands = []
    for root, dirs, files in os.walk(clone):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
        depth = os.path.relpath(root, clone).count(os.sep)
        if depth > 2:
            dirs[:] = []
            continue
        if "package.json" in files:
            try:
                pkg = json.load(open(os.path.join(root, "package.json")))
            except Exception:
                continue
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            if "express" in deps:
                rel = os.path.relpath(root, clone)
                bonus = 0 if re.search(r"(server|backend|api)", rel, re.I) else 1
                cands.append((depth + bonus, rel, pkg))
    if not cands:
        return None, None
    cands.sort(key=lambda x: x[0])
    return os.path.join(clone, cands[0][1]), cands[0][2]


def entry_cmd(app_dir, pkg):
    start = (pkg.get("scripts") or {}).get("start", "")
    m = re.search(r"node\s+(?:--\S+\s+)*([\w./-]+\.(?:js|mjs|cjs))", start)
    if m and os.path.exists(os.path.join(app_dir, m.group(1))):
        return ["node", m.group(1)], f"scripts.start: {start[:80]}"
    m = re.search(r"nodemon\s+(?:--\S+\s+)*([\w./-]+\.(?:js|mjs|cjs))", start)
    if m and os.path.exists(os.path.join(app_dir, m.group(1))):
        return ["node", m.group(1)], f"scripts.start(nodemon->node): {start[:80]}"
    main = pkg.get("main", "")
    if main and os.path.exists(os.path.join(app_dir, main)):
        return ["node", main], f"package.json main: {main}"
    for name in ("server.js", "index.js", "app.js", "src/server.js",
                 "src/index.js", "src/app.js", "bin/www"):
        if os.path.exists(os.path.join(app_dir, name)):
            return ["node", name], f"conventional entry: {name}"
    return None, f"no entry found (start={start[:80]!r} main={main!r})"


def path_variants(ep):
    """Static reader loses app.use mount prefixes; try declared variants."""
    p, f = ep["path"], ep["file"]
    out = [p]
    if not p.startswith("/api"):
        out.append("/api" + p)
    base = re.sub(r"\.(routes?|controller|js|ts|mjs|cjs)$", "", os.path.basename(f), flags=re.I)
    base = re.sub(r"[^A-Za-z0-9_-]", "", base).lower()
    if base and base not in ("index", "app", "server", "routes", "router"):
        for pref in (f"/api/{base}", f"/{base}", f"/api/{base}s", f"/{base}s"):
            v = pref + (p if p.startswith("/") else "/" + p)
            if v not in out:
                out.append(v)
        # path already contains resource, e.g. /users/:id mounted at /api
        if p.count("/") >= 2:
            v = "/api" + p
            if v not in out:
                out.append(v)
    return out


def first_id(text):
    try:
        d = json.loads(text)
    except Exception:
        return ""
    def walk(x):
        if isinstance(x, dict):
            for k in ("_id", "id", "userId", "slug"):
                if x.get(k) not in (None, ""):
                    return str(x[k])
            for v in x.values():
                r = walk(v)
                if r:
                    return r
        if isinstance(x, list) and x:
            return walk(x[0])
        return ""
    return walk(d)


def measure(repo):
    s = slug(repo)
    raw_dir = os.path.join(RAW, s)
    os.makedirs(raw_dir, exist_ok=True)
    clone = os.path.join(WORK, s)
    res = {"repo": repo, "attempted": True, "booted": False,
           "authenticated": False, "candidates": 0, "confirmed": 0,
           "unconfirmed": 0, "couldnt_run": 0, "reasons": [], "findings": []}
    if os.path.exists(clone):
        shutil.rmtree(clone, ignore_errors=True)
    os.makedirs(os.path.join(WORK, "home"), exist_ok=True)
    rc, out = run(["git", "clone", "--depth", "1",
                   f"https://github.com/{repo}.git", clone], timeout=180)
    if rc != 0:
        res["reasons"].append(f"clone failed rc={rc}: {out[-300:]}")
        res["couldnt_run"] = 1
        return finish(res, raw_dir, clone)
    rc, sha = run(["git", "-C", clone, "rev-parse", "HEAD"], timeout=30)
    res["commit"] = sha.strip()
    res["security_md"] = any(os.path.exists(os.path.join(clone, p)) for p in
                             ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"))
    # --- static ---
    endpoints = [e.to_dict() for e in idor.read_express_code(clone)]
    res["endpoints_total"] = len(endpoints)
    cands = [e for e in endpoints if e["object_param"] and e["has_auth"]
             and not e["has_ownership_check"]]
    res["candidates"] = len(cands)
    res["candidate_list"] = [{k: e[k] for k in
        ("method", "path", "file", "line", "middleware", "object_param")} for e in cands]
    res["object_endpoints_authed"] = sum(1 for e in endpoints
                                         if e["object_param"] and e["has_auth"])
    json.dump(endpoints, open(os.path.join(raw_dir, "endpoints.json"), "w"), indent=1)
    # handler snippets for manual audit sample (small excerpts, private raw/)
    with open(os.path.join(raw_dir, "handlers.txt"), "w") as fh:
        for e in cands[:12]:
            try:
                lines = open(os.path.join(clone, e["file"]),
                             encoding="utf-8", errors="replace").read().splitlines()
                fh.write(f"\n=== {e['method']} {e['path']} {e['file']}:{e['line']} mw={e['middleware']}\n")
                fh.write("\n".join(lines[max(0, e["line"] - 3):e["line"] + 38]) + "\n")
            except OSError as ex:
                fh.write(f"\n=== {e} unreadable {ex}\n")
    rules_path = os.path.join(HERE, "semgrep-rules.yaml")
    if not os.path.exists(rules_path):
        open(rules_path, "w").write(RULES)
    # Semgrep is our own tool (wrapper resolves under $HOME/tools); the
    # third-party app itself always runs with the scrubbed env below.
    sg_path = os.path.join(raw_dir, "semgrep.json")
    rc, out = run([SEMGREP, "--config", rules_path, "--json", "--metrics=off",
                   "--disable-version-check", "--exclude", "node_modules",
                   "--timeout", "60", "--output", sg_path, clone], timeout=240,
                  env={**scrub_env(0), "HOME": os.path.expanduser("~")})
    try:
        sg = json.load(open(sg_path))
        res["semgrep_hits"] = len(sg.get("results", []))
        res["semgrep_by_rule"] = {}
        for r in sg.get("results", []):
            k = r.get("check_id", "?").split(".")[-1]
            res["semgrep_by_rule"][k] = res["semgrep_by_rule"].get(k, 0) + 1
    except Exception:
        res["semgrep_hits"] = None
        res["reasons"].append(f"semgrep output unparseable rc={rc}: {out[-200:]}")
    # --- install + boot ---
    if os.environ.get("STATIC_ONLY"):
        res["reasons"].append(
            "static-only pass: install/boot not attempted in this pass "
            "(environment SIGTERM-killed long npm installs; see RESULTS.md)")
        res["couldnt_run"] = max(1, len(cands))
        return finish(res, raw_dir, clone)
    app_dir, pkg = find_app_dir(clone)
    if not app_dir:
        res["reasons"].append("no package.json with express dependency (depth<=2)")
        res["couldnt_run"] = max(1, len(cands))
        return finish(res, raw_dir, clone)
    res["app_dir"] = os.path.relpath(app_dir, clone)
    env = scrub_env(0)
    env["npm_config_cache"] = os.path.join(WORK, "npm-cache")
    # VM egress goes through a proxy; npm (our fetcher) needs it or it hangs.
    # Proxy vars are passed to npm only, never to the third-party app process.
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
              "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY",
              "NODE_USE_ENV_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"):
        if k in os.environ:
            env[k] = os.environ[k]
    t0 = time.time()
    # Prod deps only (boot measurement; devDeps excluded, noted in RESULTS).
    # Proxy latency is ~20s/fetch, so shared cache + many sockets matter.
    rc, out = run(["npm", "install", "--ignore-scripts", "--no-audit",
                   "--no-fund", "--omit=dev", "--prefer-offline",
                   "--maxsockets=50", "--fetch-retries=1",
                   "--loglevel=error"], cwd=app_dir, env=env, timeout=300)
    res["install_seconds"] = round(time.time() - t0, 1)
    res["install_rc"] = rc
    open(os.path.join(raw_dir, "install.log"), "w").write(out[-6000:])
    if rc != 0:
        res["reasons"].append(f"npm install failed rc={rc} (see install.log tail)")
        res["couldnt_run"] = max(1, len(cands))
        return finish(res, raw_dir, clone)
    cmd, how = entry_cmd(app_dir, pkg)
    res["entry"] = how
    if not cmd:
        res["reasons"].append(how)
        res["couldnt_run"] = max(1, len(cands))
        return finish(res, raw_dir, clone)
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    log = open(os.path.join(raw_dir, "boot.log"), "w")
    proc = subprocess.Popen(cmd, cwd=app_dir, env=scrub_env(port),
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        ready, last = False, ""
        for _ in range(60):
            if proc.poll() is not None:
                break
            st, _h, body = http("GET", base + "/", timeout=3)
            last = f"GET / -> {st}"
            if st != 0:
                ready = True
                break
            time.sleep(0.5)
        res["booted"] = ready
        res["boot_probe"] = last
        if not ready:
            res["reasons"].append(
                f"did not answer on loopback within 30s (proc rc={proc.poll()}); see boot.log")
            res["couldnt_run"] = max(1, len(cands))
            return finish(res, raw_dir, clone)
        authenticate_and_confirm(res, endpoints, cands, base)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()
    return finish(res, raw_dir, clone)


def authenticate_and_confirm(res, endpoints, cands, base):
    # register/login paths from static endpoints first, then common variants
    def paths_for(words, defaults):
        found = []
        for e in endpoints:
            if e["method"] == "POST" and any(w in e["path"].lower() for w in words):
                for v in path_variants(e):
                    if ":" not in v and v not in found:
                        found.append(v)
        for d in defaults:
            if d not in found:
                found.append(d)
        return found[:14]
    reg_paths = paths_for(["register", "signup", "sign-up"],
                          ["/api/auth/register", "/api/register", "/register",
                           "/api/users", "/api/auth/signup", "/signup"])
    login_paths = paths_for(["login", "signin", "sign-in"],
                            ["/api/auth/login", "/api/login", "/login",
                             "/api/users/login", "/api/auth/signin"])
    uniq = str(int(time.time()))[-6:]
    users = []
    for tag in ("owner", "attacker"):
        users.append({"username": f"aegis{tag}{uniq}",
                      "email": f"aegis{tag}{uniq}@example.local",
                      "password": "Lab-Pass-12345!", "name": f"Aegis {tag}",
                      "firstName": "Aegis", "lastName": tag})
    reg_log = []
    owner_id = ""
    for i, u in enumerate(users):
        ok = False
        for p in reg_paths:
            st, _h, body = http("POST", base + p, body=u, timeout=8)
            reg_log.append(f"{u['username']} POST {p} -> {st} {body[:120]!r}")
            if st in (200, 201):
                ok = True
                if i == 0:
                    owner_id = first_id(body)
                break
            if st == 0:
                break
        u["registered"] = ok
    res["register_log"] = reg_log[:16]
    # login strictly via AccountPool (username/password JSON, token/cookie capture)
    pool = None
    for lp in login_paths:
        pool_try = idor.AccountPool(base, login_path=lp)
        a0 = pool_try.add(users[0]["username"], users[0]["password"])
        a1 = pool_try.add(users[1]["username"], users[1]["password"])
        ok0 = pool_try.login(a0)
        # some apps log in by email in the username field
        if not ok0:
            a0.username = users[0]["email"]
            ok0 = pool_try.login(a0)
        if ok0:
            a1.username = users[1]["email"] if a0.username == users[0]["email"] else users[1]["username"]
            ok1 = pool_try.login(a1)
            res["login_path"] = lp
            res["login_detail"] = f"owner login ok via {lp}; attacker ok={ok1}"
            if ok1:
                pool, owner, attacker = pool_try, a0, a1
            break
    if not pool:
        res["reasons"].append(
            "authentication failed: register ok="
            f"{[u['registered'] for u in users]}; AccountPool login "
            "(username/password JSON, token-or-cookie capture) failed on "
            f"{len(login_paths)} login path variants")
        res["couldnt_run"] = max(1, len(cands))
        return
    res["authenticated"] = True
    ctx = idor.prove_ownership(idor.ProjectLink(staging_url=base),
                               allow_loopback_lab=True)
    # owner object: try creating via authed non-object POST collections
    created_id, marker = "", MARKER
    create_log = []
    for e in endpoints:
        if e["method"] != "POST" or e["object_param"] or not e["has_auth"]:
            continue
        if any(w in e["path"].lower() for w in ("login", "register", "signup", "auth")):
            continue
        for v in path_variants(e)[:3]:
            if ":" in v:
                continue
            st, _h, body = pool.request(owner, "POST", v, body={
                "title": MARKER, "name": MARKER, "body": MARKER,
                "description": MARKER, "content": MARKER, "text": MARKER})
            create_log.append(f"POST {v} -> {st} {body[:100]!r}")
            if st in (200, 201) and MARKER in body:
                created_id = first_id(body)
                break
        if created_id:
            break
    res["create_log"] = create_log[:12]
    if not owner_id:
        for p in ("/api/auth/me", "/api/me", "/me", "/api/users/me",
                  "/api/profile", "/api/auth/profile"):
            st, _h, body = pool.request(owner, "GET", p)
            if st == 200:
                owner_id = first_id(body)
                if owner_id:
                    break
    res["owner_object_id_found"] = bool(created_id)
    res["owner_user_id_found"] = bool(owner_id)
    get_cands = [e for e in cands if e["method"] == "GET"][:5]
    res["candidates_tested_cap"] = "top 5 GET candidates"
    if not get_cands:
        res["reasons"].append("no GET candidates to confirm (read-only GET only)")
        res["couldnt_run"] = len(cands)
        return
    for e in get_cands:
        ids = [x for x in (created_id, owner_id, "1") if x]
        markers = [MARKER, users[0]["username"], users[0]["email"]]
        best = None
        for v in path_variants(e):
            for oid in ids:
                for mk in markers:
                    f = idor.confirm_idor(ctx, pool, v, owner, attacker,
                                          oid, mk, method="GET")
                    if f.state == "confirmed":
                        best = (v, oid, mk, f)
                        break
                    if f.state in ("clean", "suspected") and best is None:
                        best = (v, oid, mk, f)
                if best and best[3].state == "confirmed":
                    break
            if best and best[3].state == "confirmed":
                break
        if best is None:
            res["couldnt_run"] += 1
            res["findings"].append({
                "endpoint": f"GET {e['path']}", "file": e["file"],
                "line": e["line"], "state": "not-tested",
                "evidence": "owner control never returned 200+marker on "
                            f"{len(path_variants(e))} path variants x ids {ids}"})
        else:
            v, oid, mk, f = best
            if f.state == "confirmed":
                res["confirmed"] += 1
            else:
                res["unconfirmed"] += 1
            res["findings"].append({
                "endpoint": f"GET {v}", "static_path": e["path"],
                "file": e["file"], "line": e["line"], "state": f.state,
                "object_id_kind": "created" if oid == created_id else
                                  ("owner-user" if oid == owner_id else "literal-1"),
                "marker_kind": "created-marker" if mk == MARKER else "owner-identity",
                "control": f.control, "attack": f.attack,
                "evidence": f.evidence})
    # candidates beyond tested GET cap / non-GET = couldn't-run (read-only rule)
    res["couldnt_run"] += max(0, len(cands) - len(get_cands))
    if len(cands) > len(get_cands):
        res["reasons"].append(
            f"{len(cands) - len(get_cands)} candidate(s) not confirm-tested: "
            "non-GET or beyond top-5 GET cap (read-only GET confirmation)")


def finish(res, raw_dir, clone):
    json.dump(res, open(os.path.join(raw_dir, "summary.json"), "w"), indent=1)
    hashes = []
    for name in sorted(os.listdir(raw_dir)):
        p = os.path.join(raw_dir, name)
        if os.path.isfile(p):
            hashes.append(f"{hashlib.sha256(open(p,'rb').read()).hexdigest()}  {name}")
    open(os.path.join(raw_dir, "SHA256SUMS.txt"), "w").write("\n".join(hashes) + "\n")
    if os.path.exists(clone):
        shutil.rmtree(clone, ignore_errors=True)
    print(json.dumps({k: res.get(k) for k in
          ("repo", "booted", "authenticated", "candidates", "confirmed",
           "unconfirmed", "couldnt_run", "semgrep_hits", "reasons")}), flush=True)
    return res


def main():
    only = sys.argv[1:] or REPOS
    os.makedirs(WORK, exist_ok=True)
    results = []
    for repo in REPOS:
        if repo not in only:
            continue
        print(f"== {repo}", flush=True)
        try:
            results.append(measure(repo))
        except Exception as e:  # harness failure is a loss, recorded, not hidden
            import traceback
            traceback.print_exc()
            raw_dir = os.path.join(RAW, slug(repo))
            os.makedirs(raw_dir, exist_ok=True)
            res = {"repo": repo, "attempted": True, "booted": False,
                   "authenticated": False, "candidates": 0, "confirmed": 0,
                   "unconfirmed": 0, "couldnt_run": 1,
                   "reasons": [f"harness exception {type(e).__name__}: {e}"],
                   "findings": []}
            results.append(finish(res, raw_dir, os.path.join(WORK, slug(repo))))
    json.dump(results, open(os.path.join(RAW, "all-summaries.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
