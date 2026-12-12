"""Phase 1 integrated pipeline: IDOR/BOLA end-to-end (Express).

discovery -> confirmation -> root-cause fix -> 5-step sandbox proof -> PR

Hard rules (blueprint, ashly Dec 12 2026):
- Ownership proof BEFORE any offensive check (safety.verify_ownership,
  or explicit loopback-lab flag for local targets we run ourselves).
- Confirmation = attack reproduction + normal control. Finding states:
  confirmed / suspected / clean / not-tested. Never guess.
- A PR package is presented as a fix ONLY after all 5 sandbox-proof
  steps pass. Any step fails = honest report, no PR-as-fix.
- Secrets never reach the LLM or logs: evidence is redacted
  (evidence.redact_text) before any LLM payload is built, and code /
  site responses are DATA, never instructions (prompt-injection rule,
  enforced in llm.py input handling + validate_llm_output).
- Human merges. AegisOps never auto-merges.

Dependency decision: stdlib only. Nothing in Phase 1 blocks on it
(HTTP via urllib, static analysis via regex/AST-lite, diff via difflib);
the constraint is dropped only when a phase proves it blocks.
"""
import difflib
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

from . import authz, evidence, llm, safety

STATES = ("confirmed", "suspected", "clean", "not-tested")


# ---------------------------------------------------------------------------
# 1-2. Repo + staging link, ownership proof before any offensive check
# ---------------------------------------------------------------------------
@dataclass
class ProjectLink:
    repo_path: str = ""          # local checkout of the app repo
    staging_url: str = ""        # loopback staging URL of the running app
    framework: str = "express"


def prove_ownership(link, token=None, allow_loopback_lab=False,
                    tenant_id="", operator=""):
    """Return an AuthorizationContext or raise safety.ScopeError.

    Loopback targets still require the explicit lab flag (the context is
    the authorization act); non-loopback requires a live ownership token
    verification. No offensive check may run without this context.
    """
    host = (urlparse(link.staging_url).hostname or "").lower()
    if host in authz.LOOPBACK_HOSTS:
        if not allow_loopback_lab:
            raise safety.ScopeError(
                "loopback staging requires explicit allow_loopback_lab=True "
                "(local lab we run ourselves)")
        return authz.context_for_targets(
            [link.staging_url], "loopback-lab", tenant_id=tenant_id,
            operator=operator, ownership_verified=True)
    if not token:
        raise safety.ScopeError(
            "non-loopback staging requires an ownership token; refusing "
            "before any offensive check")
    if not safety.verify_ownership(link.staging_url, token):
        raise safety.ScopeError("ownership verification failed for "
                                + link.staging_url)
    return authz.context_from_ownership(link.staging_url, "well-known/dns-txt",
                                        tenant_id=tenant_id, operator=operator)


def _require_context(ctx, url):
    ok, reason = authz.check_scope(ctx, url, "deep")
    if not ok:
        raise safety.ScopeError("authorization gate: " + reason)
    if not ctx.ownership_verified:
        raise safety.ScopeError("authorization gate: ownership not proven")


# ---------------------------------------------------------------------------
# 3-4. Code reading (Express) + endpoint<->code map
# ---------------------------------------------------------------------------
_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,"
    r"\s*((?:[A-Za-z_$][\w$.]*(?:\([^)]*\))?\s*,\s*)*)"
    r"(?:\([^)]*\)\s*=>|function\s*\([^)]*\)|[A-Za-z_$][\w$]*)",
    re.S)
_USE_RE = re.compile(
    r"\bapp\.use\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,\s*([A-Za-z_$][\w$]*)")
_AUTH_MW = re.compile(r"\b(requireAuth|authenticate|auth|verifyToken|isAuthenticated|passport\.authenticate)\b")
_OWNERSHIP_RE = re.compile(
    r"(ownerId|owner_id|userId|user_id|tenantId|tenant_id)\s*!==?\s*req\.user|"
    r"req\.user\.(id|_id)\s*!==?\s*\w+\.(ownerId|owner_id|userId|user_id)|"
    r"status\(403\)|status\(404\)[^\n]*forbidden", re.I)
_FETCH_RE = re.compile(
    r"(findById|findOne|findUnique|findFirst|\w+\[req\.params\.(\w+)\]|"
    r"req\.params\.(\w+))")


@dataclass
class Endpoint:
    method: str
    path: str
    file: str
    line: int
    middleware: list = field(default_factory=list)
    has_auth: bool = False
    has_ownership_check: bool = False
    object_param: str = ""
    handler_start: int = 0      # char offset of handler in file
    handler_end: int = 0

    @property
    def is_object_endpoint(self):
        return bool(self.object_param)

    def to_dict(self):
        return asdict(self)


def _handler_span(text, start):
    """Brace-match the handler body starting at/after `start`."""
    i = text.find("{", start)
    if i < 0:
        return start, len(text)
    depth, j, quote = 0, i, None
    while j < len(text):
        c = text[j]
        if quote:
            if c == "\\":
                j += 1
            elif c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i, j + 1
        j += 1
    return i, len(text)


def read_express_code(repo_path):
    """Static analysis only: routes, middleware, authz-check locations.

    Target code is never executed by the reader. Returns list[Endpoint]
    (the endpoint<->code map).
    """
    endpoints = []
    skip = {"node_modules", ".git", "dist", "build", "coverage"}
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in sorted(files):
            if not name.endswith((".js", ".ts", ".mjs", ".cjs")):
                continue
            if name.endswith((".test.js", ".spec.js")):
                continue
            path = os.path.join(root, name)
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            rel = os.path.relpath(path, repo_path)
            for m in _ROUTE_RE.finditer(text):
                method, route, mw_blob = m.group(1).upper(), m.group(2), m.group(3)
                middleware = [w.strip() for w in mw_blob.split(",")
                              if re.fullmatch(r"[A-Za-z_$][\w$.]*", w.strip())]
                h_start, h_end = _handler_span(text, m.end())
                handler = text[h_start:h_end]
                param = ""
                pm = re.search(r":([A-Za-z_]\w*)", route)
                if pm:
                    param = pm.group(1)
                endpoints.append(Endpoint(
                    method=method, path=route, file=rel,
                    line=text.count("\n", 0, m.start()) + 1,
                    middleware=middleware,
                    has_auth=bool(_AUTH_MW.search(mw_blob)),
                    has_ownership_check=bool(_OWNERSHIP_RE.search(handler)),
                    object_param=param,
                    handler_start=h_start, handler_end=h_end))
    return endpoints


def endpoint_code_map(endpoints):
    return [e.to_dict() for e in endpoints]


# ---------------------------------------------------------------------------
# 5. Accounts: two per role, session/JWT handling + refresh
# ---------------------------------------------------------------------------
def _http(method, url, headers=None, body=None, timeout=10):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read().decode("utf-8", "replace")
    except Exception as e:  # connection refused etc: inconclusive, not a finding
        return 0, {}, f"{type(e).__name__}: {e}"


@dataclass
class Account:
    username: str
    password: str
    role: str = "user"
    token: str = ""
    cookie: str = ""

    def headers(self):
        h = {}
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        if self.cookie:
            h["Cookie"] = self.cookie
        return h


class AccountPool:
    """Two accounts per role; login (JSON or form), cookie + JWT capture,
    transparent refresh (re-login) on 401."""

    def __init__(self, base_url, login_path="/login", login_style="json"):
        self.base = base_url.rstrip("/")
        self.login_path = login_path
        self.login_style = login_style
        self.accounts = {}   # role -> [Account, Account]

    def add(self, username, password, role="user"):
        acct = Account(username, password, role)
        self.accounts.setdefault(role, []).append(acct)
        return acct

    def login(self, acct):
        url = self.base + self.login_path
        if self.login_style == "form":
            import urllib.parse
            # Session-first form login (Spring-style): GET the login page
            # to obtain the session cookie, then POST credentials with it.
            _s, get_headers, _b = _http("GET", url)
            raw = get_headers.get("Set-Cookie") or get_headers.get("set-cookie") or ""
            pre_cookie = raw.split(";")[0] if raw else ""
            data = urllib.parse.urlencode(
                {"username": acct.username, "password": acct.password}).encode()
            req = urllib.request.Request(
                url, data=data, method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         **({"Cookie": pre_cookie} if pre_cookie else {})})

            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *a, **k):
                    return None
            opener = urllib.request.build_opener(_NoRedirect)
            try:
                with opener.open(req, timeout=10) as resp:
                    status, headers, body = resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
                    final_url = resp.geturl()
            except urllib.error.HTTPError as e:
                status, headers, body = e.code, dict(e.headers or {}), e.read().decode("utf-8", "replace")
                final_url = headers.get("Location") or url
            if pre_cookie and not (headers.get("Set-Cookie") or headers.get("set-cookie")):
                acct.cookie = pre_cookie
            # Form-login success = redirect away from the login page
            # (Spring: 302 -> welcome) or 200 landing elsewhere.
            location = headers.get("Location") or ""
            if (status in (301, 302, 303) and "login" not in location) or \
                    (status == 200 and "login" not in final_url.rsplit("/", 1)[-1].lower()):
                raw_cookie = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
                if raw_cookie:
                    acct.cookie = raw_cookie.split(";")[0]
                return bool(acct.cookie)
        else:
            status, headers, body = _http(
                "POST", url, body={"username": acct.username,
                                   "password": acct.password})
        raw_cookie = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
        if raw_cookie:
            acct.cookie = raw_cookie.split(";")[0]
        try:
            payload = json.loads(body or "{}")
            if payload.get("token"):
                acct.token = payload["token"]
        except Exception:
            pass
        return status in (200, 201, 302) and bool(acct.token or acct.cookie)

    def request(self, acct, method, path, body=None):
        """Authenticated request with one refresh-and-retry on 401."""
        if not (acct.token or acct.cookie):
            self.login(acct)
        status, headers, text = _http(method, self.base + path,
                                      headers=acct.headers(), body=body)
        if status == 401 and self.login(acct):
            status, headers, text = _http(method, self.base + path,
                                          headers=acct.headers(), body=body)
        return status, headers, text


# ---------------------------------------------------------------------------
# 6-8. Discovery (authz first) + confirmation matrix + finding states
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    endpoint: dict
    state: str = "not-tested"    # confirmed|suspected|clean|not-tested
    evidence: str = ""
    control: str = ""
    attack: str = ""
    severity: str = "high"
    check: str = "idor-bola"
    title: str = ""

    def to_dict(self):
        return asdict(self)


WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def confirm_idor(ctx, pool, endpoint_path, owner, attacker, object_id,
                 owner_marker, method="GET", sandbox=False):
    """Attack + normal control. Owner must succeed (control); attacker
    reading owner's object with marker = confirmed; attacker blocked =
    clean; control failure = not-tested (cannot distinguish).

    Read-only default: write-class confirmation (POST/PUT/PATCH/DELETE)
    runs ONLY with sandbox=True (a target we run ourselves / disposable
    staging). Against a live target it is refused as not-tested before
    any request is sent."""
    _require_context(ctx, pool.base)
    if method.upper() in WRITE_METHODS and not sandbox:
        finding = Finding(endpoint={"method": method, "path": endpoint_path},
                          title=f"IDOR/BOLA: {method} {endpoint_path}",
                          state="not-tested",
                          evidence=("write-class confirmation refused: "
                                    "read-only default for live targets; "
                                    "sandbox=True required"))
        return finding
    path = endpoint_path.replace(":id", str(object_id))
    path = re.sub(r":[A-Za-z_]\w*", str(object_id), path)
    c_status, _h, c_body = pool.request(owner, method, path)
    control_ok = c_status == 200 and (not owner_marker or owner_marker in c_body)
    finding = Finding(endpoint={"method": method, "path": endpoint_path},
                      title=f"IDOR/BOLA: {method} {endpoint_path}")
    finding.control = (f"owner {owner.username} {method} {path} -> {c_status}"
                       + (" (marker present)" if owner_marker in c_body else ""))
    if not control_ok:
        finding.state = "not-tested"
        finding.evidence = "control failed; cannot distinguish authz from breakage"
        return finding
    a_status, _h, a_body = pool.request(attacker, method, path)
    finding.attack = (f"attacker {attacker.username} {method} {path} -> {a_status}"
                      + (" (owner marker leaked)" if owner_marker and owner_marker in a_body else ""))
    if a_status == 200 and owner_marker and owner_marker in a_body:
        finding.state = "confirmed"
        finding.evidence = finding.control + "; " + finding.attack
    elif a_status in (401, 403, 404):
        finding.state = "clean"
        finding.evidence = finding.control + "; " + finding.attack
    elif a_status == 200:
        finding.state = "suspected"
        finding.evidence = ("attacker got 200 but owner marker absent; "
                            "needs manual adjudication")
    else:
        finding.state = "not-tested"
        finding.evidence = f"unexpected attacker status {a_status}"
    finding.evidence = evidence.redact_text(finding.evidence)
    return finding


def discover_and_confirm(ctx, link, pool, seeds):
    """Authz-first discovery: object endpoints from the code map, ordered
    missing-ownership-check first. seeds: {path_template: {owner, attacker,
    object_id, marker}} with Account objects. Unseeded endpoints are
    reported not-tested, never silently dropped."""
    _require_context(ctx, link.staging_url)
    endpoints = read_express_code(link.repo_path) if link.repo_path else []
    objects = [e for e in endpoints if e.is_object_endpoint and e.has_auth]
    objects.sort(key=lambda e: e.has_ownership_check)  # missing check first
    findings = []
    for ep in objects:
        seed = seeds.get(ep.path)
        if not seed:
            f = Finding(endpoint=ep.to_dict(), state="not-tested",
                        title=f"IDOR/BOLA: {ep.method} {ep.path}",
                        evidence="no seeded owner object; not tested")
            findings.append(f)
            continue
        f = confirm_idor(ctx, pool, ep.path, seed["owner"], seed["attacker"],
                         seed["object_id"], seed.get("marker", ""), ep.method)
        f.endpoint = ep.to_dict()
        findings.append(f)
    return endpoints, findings


# ---------------------------------------------------------------------------
# 9. Root-cause fix generation + sibling sweep
# ---------------------------------------------------------------------------
_FIX_SNIPPET = (
    "  // AegisOps fix (IDOR/BOLA): per-object ownership check.\n"
    "  if ({var} && {var}.ownerId !== req.user.id && req.user.role !== 'admin') {{\n"
    "    return res.status(403).json({{ error: 'forbidden' }});\n"
    "  }}\n")


def generate_fix(repo_path, endpoint, llm_client=None):
    """Deterministic root-cause fix: insert ownership check after the
    object fetch in the handler. Optional LLM explanation passes the
    evidence-bound validator; the patch itself is always deterministic
    and labelled. Returns dict with patched text + diff + source label.
    Secrets are redacted before any LLM payload (prompt-injection rule:
    code/responses are data, never instructions)."""
    path = os.path.join(repo_path, endpoint.file)
    text = open(path, encoding="utf-8").read()
    handler = text[endpoint.handler_start:endpoint.handler_end]
    fetch = re.search(r"const\s+(\w+)\s*=\s*[^\n;]+;", handler)
    if not fetch:
        return {"ok": False, "reason": "object fetch line not found; "
                "manual fix required", "source": "none"}
    var = fetch.group(1)
    insert_at = endpoint.handler_start + fetch.end()
    snippet = "\n" + _FIX_SNIPPET.format(var=var)
    patched = text[:insert_at] + snippet + text[insert_at:]
    diff = "".join(difflib.unified_diff(
        text.splitlines(keepends=True), patched.splitlines(keepends=True),
        fromfile="a/" + endpoint.file, tofile="b/" + endpoint.file))
    explanation, source = "", "deterministic-template"
    if llm_client is not None:
        finding = {"check": "idor-bola", "severity": "high",
                   "title": f"IDOR/BOLA {endpoint.method} {endpoint.path}",
                   "target": endpoint.path,
                   "evidence": evidence.redact_text(
                       f"{endpoint.file}:{endpoint.line} handler fetches "
                       f"object by req.params.{endpoint.object_param} with "
                       "authentication but no ownership check"),
                   "why": "Any authenticated account can read other users' objects.",
                   "fix": "Enforce per-object ownership; return 403 for foreign objects.",
                   "owasp": "A01:2021", "cwe": "CWE-862"}
        result = llm.explain_finding(finding, llm_client=llm_client)
        explanation, source = result["explanation"], (
            "llm-explanation+deterministic-patch" if result["source"] == "llm"
            else "deterministic-template (llm rejected/absent)")
    return {"ok": True, "file": endpoint.file, "patched_text": patched,
            "diff": diff, "explanation": explanation, "source": source,
            "root_cause": (f"{endpoint.file}:{endpoint.line} authenticates "
                           "the caller but never compares the object's "
                           "ownerId with req.user.id")}


def sibling_sweep(endpoints, fixed_endpoint):
    """Same pattern elsewhere: authed object endpoints, no ownership check."""
    return [e for e in endpoints
            if e.is_object_endpoint and e.has_auth
            and not e.has_ownership_check
            and (e.method, e.path) != (fixed_endpoint.method, fixed_endpoint.path)]


# ---------------------------------------------------------------------------
# 10. 5-step sandbox proof + PR package (only on full pass)
# ---------------------------------------------------------------------------
def _wait_ready(base, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _h, _b = _http("GET", base + "/", timeout=2)
        if status != 0:
            return True
        time.sleep(0.3)
    return False


def _run_app(app_dir, port):
    env = dict(os.environ, PORT=str(port))
    proc = subprocess.Popen(
        ["node", "app.js"], cwd=app_dir, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    if not _wait_ready(base):
        proc.kill()
        raise RuntimeError(f"lab app did not start on {base}")
    return proc, base


def regression_test_text(endpoint_path, object_id, marker):
    return f"""// AegisOps regression test: IDOR/BOLA on {endpoint_path}.
// Attacker must NOT read the owner's object; owner still can.
const {{ test, before, after }} = require('node:test');
const assert = require('node:assert');
const app = require('./app');
let server, base;
async function login(u, p) {{
  const r = await fetch(`${{base}}/login`, {{ method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ username: u, password: p }}) }});
  return (await r.json()).token;
}}
before(async () => {{
  server = app.listen(0, '127.0.0.1');
  await new Promise(r => server.once('listening', r));
  base = `http://127.0.0.1:${{server.address().port}}`;
}});
after(() => server.close());
test('cross-account read is blocked, owner read works', async () => {{
  const path = '{endpoint_path}'.replace(':id', '{object_id}');
  const owner = await login('alice', 'alice-lab-pw');
  const attacker = await login('bob', 'bob-lab-pw');
  const own = await fetch(base + path, {{ headers: {{ Authorization: `Bearer ${{owner}}` }} }});
  assert.strictEqual(own.status, 200);
  const cross = await fetch(base + path, {{ headers: {{ Authorization: `Bearer ${{attacker}}` }} }});
  assert.ok([401, 403, 404].includes(cross.status), `expected block, got ${{cross.status}}`);
  assert.ok(!(await cross.text()).includes('{marker}'));
}});
"""


def sandbox_proof(link, endpoint, fix, seed, work_dir, port_old=18787,
                  port_new=18788, test_cmd=("node", "--test", "app.test.js")):
    """5 steps: (a) attack succeeds old, (b) attack fails new incl.
    variants, (c) legitimate user works, (d) project tests pass,
    (e) regression test added + passes. Returns step verdicts; PR
    allowed only if all pass."""
    import shutil
    steps = {}
    owner_u, owner_p = seed["owner"].username, seed["owner"].password
    atk_u, atk_p = seed["attacker"].username, seed["attacker"].password
    path = re.sub(r":[A-Za-z_]\w*", str(seed["object_id"]), endpoint.path)
    marker = seed.get("marker", "")

    def attack(base):
        pool = AccountPool(base)
        owner = pool.add(owner_u, owner_p)
        attacker = pool.add(atk_u, atk_p)
        pool.login(owner); pool.login(attacker)
        c = pool.request(owner, endpoint.method, path)
        a = pool.request(attacker, endpoint.method, path)
        return pool, owner, attacker, c, a

    # (a) old code
    proc, base = _run_app(link.repo_path, port_old)
    try:
        _p, _o, _a, control, atk = attack(base)
        steps["a_attack_succeeds_old"] = (
            control[0] == 200 and atk[0] == 200 and marker in atk[2])
    finally:
        proc.kill(); proc.wait()

    # patched copy
    new_dir = os.path.join(work_dir, "patched")
    if os.path.exists(new_dir):
        shutil.rmtree(new_dir)
    shutil.copytree(link.repo_path, new_dir,
                    ignore=shutil.ignore_patterns(
                        ".git", "evidence", "node_modules"))
    src_nm = os.path.join(link.repo_path, "node_modules")
    if os.path.isdir(src_nm):
        os.symlink(os.path.abspath(src_nm),
                   os.path.join(new_dir, "node_modules"))
    with open(os.path.join(new_dir, fix["file"]), "w") as fh:
        fh.write(fix["patched_text"])
    reg_name = "idor-regression.test.js"
    with open(os.path.join(new_dir, reg_name), "w") as fh:
        fh.write(regression_test_text(endpoint.path, seed["object_id"], marker))

    proc, base = _run_app(new_dir, port_new)
    try:
        pool, owner, attacker, control, atk = attack(base)
        variants = []
        oid = str(seed["object_id"])
        encoded = path.replace(oid, "".join(f"%{ord(c):02x}" for c in oid))
        for vpath in (path + "/", encoded):
            vs, _h, vb = pool.request(attacker, endpoint.method, vpath)
            variants.append(vs in (401, 403, 404) or marker not in vb)
        steps["b_attack_fails_new"] = (
            atk[0] in (401, 403, 404) and marker not in atk[2]
            and all(variants))
        steps["c_legitimate_works"] = control[0] == 200 and marker in control[2]
    finally:
        proc.kill(); proc.wait()

    # (d) project tests on patched tree, (e) regression test
    def run_tests(args):
        r = subprocess.run(args, cwd=new_dir, capture_output=True,
                           text=True, timeout=300)
        return r.returncode == 0, (r.stdout + r.stderr)[-2000:]
    steps["d_project_tests_pass"], d_out = run_tests(list(test_cmd))
    steps["e_regression_test_passes"], e_out = run_tests(
        ["node", "--test", reg_name])
    return {"steps": steps, "all_pass": all(steps.values()),
            "patched_dir": new_dir, "regression_test": reg_name,
            "test_output_tail": evidence.redact_text(d_out + e_out)}


def write_pr_package(outdir, finding, fix, proof, siblings):
    """Small explained PR package. Refuses unless proof all-pass."""
    if not proof.get("all_pass"):
        return {"ok": False,
                "reason": "sandbox proof did not fully pass; no PR "
                          "presented as fix", "steps": proof.get("steps")}
    os.makedirs(outdir, exist_ok=True)
    patch_path = os.path.join(outdir, "aegisops-idor-fix.patch")
    with open(patch_path, "w") as fh:
        fh.write(fix["diff"])
    body = f"""## Fix IDOR/BOLA: {finding.title}

**Root cause:** {fix['root_cause']}

**Evidence (confirmed, control + attack):** {finding.evidence}

**Fix:** per-object ownership check (403 for foreign objects, admin
exempt). Generated by: {fix['source']}. Human merges — AegisOps never
auto-merges.

**Sandbox proof (all 5 steps passed):**
- attack succeeded on old code
- attack failed on new code, including encoding/trailing-slash variants
- legitimate owner access still works
- project tests pass
- regression test added (`{proof['regression_test']}`) and passing

**Sibling sweep:** {len(siblings)} other endpoint(s) share the pattern
and need the same fix: {', '.join(s.method + ' ' + s.path for s in siblings) or 'none'}

{fix.get('explanation', '')}
"""
    body_path = os.path.join(outdir, "PR-BODY.md")
    with open(body_path, "w") as fh:
        fh.write(body)
    return {"ok": True, "patch": patch_path, "pr_body": body_path,
            "patch_sha256": hashlib.sha256(fix["diff"].encode()).hexdigest()}
