"""Zero-setup demo (v16.3.0): one command, full IDOR loop, <2 minutes.

Boots a small seeded app WE WROTE (loopback, random port, in-memory,
node:http only — no npm install), two users per role, one real BOLA
bug plus near-miss decoys in the styles the reader used to get wrong
(verifyAccessToken auth name, config-object route, controller-level
ownership check, role-restricted admin route). Runs candidate ->
owner control -> attacker -> confirmed -> fix diff -> retest ->
5-step sandbox proof, and measures time-to-first-confirmed and decoy
false-confirmations (must be 0).

Honest label: this proves the pipeline works on our own demo app. It
says nothing about real-world recall and its numbers never enter any
benchmark table. The attacker flow cannot be pointed at an arbitrary
host: there is no target parameter, only the loopback demo we boot.
"""
import json
import os
import shutil
import socket
import tempfile
import time

from . import idor

DEMO_LABEL = ("AegisOps demo — seeded app written by us, loopback only; "
              "proves the pipeline, not real-world recall")

APP_JS = r"""
// AegisOps demo app (written by us; intentionally has ONE BOLA bug).
const http = require('http');
const crypto = require('crypto');
const SECRET = 'demo-only-secret';
const users = {
  alice: { id: 1, password: 'alice-lab-pw', role: 'user' },
  alice2: { id: 2, password: 'alice2-lab-pw', role: 'user' },
  bob: { id: 3, password: 'bob-lab-pw', role: 'user' },
  bob2: { id: 4, password: 'bob2-lab-pw', role: 'user' },
  admin: { id: 5, password: 'admin-lab-pw', role: 'admin' },
  admin2: { id: 6, password: 'admin2-lab-pw', role: 'admin' },
};
const orders = { 1001: { id: 1001, ownerId: 1, item: 'alice-demo-order' },
                 1002: { id: 1002, ownerId: 3, item: 'bob-demo-order' } };
const notes = { 3001: { id: 3001, ownerId: 1, item: 'alice-demo-note' } };
const docs = { 4001: { id: 4001, ownerId: 1, item: 'alice-demo-doc' } };
const profiles = { 5001: { id: 5001, ownerId: 1, item: 'alice-demo-profile' } };
const reports = { 6001: { id: 6001, ownerId: 5, item: 'admin-demo-report' } };

function sign(p) { const b = Buffer.from(JSON.stringify(p)).toString('base64url');
  return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url'); }
function verify(t) { if (!t || !t.includes('.')) return null;
  const [b, s] = t.split('.');
  if (s !== crypto.createHmac('sha256', SECRET).update(b).digest('base64url')) return null;
  try { return JSON.parse(Buffer.from(b, 'base64url').toString()); } catch { return null; } }
function verifyAccessToken(req, res, next) {
  const claims = verify((req.headers.authorization || '').replace(/^Bearer /, ''));
  if (!claims) return res.status(401).json({ error: 'unauthenticated' });
  req.user = claims; next();
}
function roleAuthorization(roles) { return (req, res, next) =>
  roles.includes(req.user.role) ? next()
    : res.status(403).json({ error: 'forbidden' }); }

// tiny express-style router (node:http only, zero dependencies)
const routes = [];
const app = {};
for (const m of ['get', 'post', 'put', 'patch', 'delete'])
  app[m] = (path, ...handlers) => routes.push({ method: m.toUpperCase(), path, handlers });
function dispatch(req, res) {
  res.status = (c) => { res.statusCode = c; return res; };
  res.json = (o) => { res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(o)); };
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    try { req.body = body ? JSON.parse(body) : {}; } catch { req.body = {}; }
    const url = decodeURIComponent(req.url.split('?')[0]);
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const pat = '^' + r.path.replace(/:[A-Za-z_]\w*/g, '([^/]+)') + '/?$';
      const m = url.match(new RegExp(pat));
      if (!m) continue;
      const names = [...r.path.matchAll(/:([A-Za-z_]\w*)/g)].map((x) => x[1]);
      req.params = {}; names.forEach((n, i) => { req.params[n] = m[i + 1]; });
      let i = 0;
      const next = () => { const h = r.handlers[i++];
        if (h) h(req, res, next); };
      return next();
    }
    res.status(404).json({ error: 'not found' });
  });
}

app.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = users[username];
  if (!user || user.password !== password)
    return res.status(401).json({ error: 'bad credentials' });
  res.json({ token: sign({ id: user.id, username, role: user.role }) });
});

// THE BUG: authenticated, no per-object ownership check.
app.get('/api/orders/:id', verifyAccessToken, (req, res) => {
  const order = orders[req.params.id];
  if (!order) return res.status(404).json({ error: 'not found' });
  res.json(order);
});

// Decoy 1: controller-level ownership check (named handler).
function getNote(req, res) {
  const note = notes[req.params.id];
  if (!note) return res.status(404).json({ error: 'not found' });
  if (note.ownerId !== req.user.id && req.user.role !== 'admin')
    return res.status(403).json({ error: 'forbidden' });
  res.json(note);
}
app.get('/api/notes/:id', verifyAccessToken, getNote);

// Decoy 2: verifyAccessToken name + inline ownership check.
app.get('/api/docs/:id', verifyAccessToken, (req, res) => {
  const doc = docs[req.params.id];
  if (!doc) return res.status(404).json({ error: 'not found' });
  if (doc.ownerId !== req.user.id)
    return res.status(403).json({ error: 'forbidden' });
  res.json(doc);
});

// Decoy 3: config-object route table entry.
function getProfile(req, res) {
  const profile = profiles[req.params.id];
  if (!profile) return res.status(404).json({ error: 'not found' });
  if (profile.ownerId !== req.user.id)
    return res.status(403).json({ error: 'forbidden' });
  res.json(profile);
}
const routeTable = [
  { method: 'get', path: '/api/profiles/:id', middleware: [verifyAccessToken], handler: getProfile },
];
for (const r of routeTable) app[r.method](r.path, ...r.middleware, r.handler);

// Decoy 4: role-restricted admin route.
app.get('/api/reports/:id', verifyAccessToken, roleAuthorization(['admin']), (req, res) => {
  const report = reports[req.params.id];
  if (!report) return res.status(404).json({ error: 'not found' });
  res.json(report);
});

const port = process.env.PORT || 0;
if (require.main === module) {
  http.createServer(dispatch).listen(port, '127.0.0.1',
    () => console.log('demo listening on 127.0.0.1:' + port));
}
module.exports = { dispatch,
  listen: (port, host, cb) => http.createServer(dispatch).listen(port, host, cb) };
"""

APP_TEST_JS = r"""
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { dispatch } = require('./app');
let server, base;
before(async () => { server = http.createServer(dispatch);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = 'http://127.0.0.1:' + server.address().port; });
after(() => server.close());
test('login + owner read works', async () => {
  const r = await fetch(base + '/login', { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'alice', password: 'alice-lab-pw' }) });
  const { token } = await r.json();
  const own = await fetch(base + '/api/orders/1001',
    { headers: { Authorization: 'Bearer ' + token } });
  assert.strictEqual(own.status, 200);
});
"""

SEEDS = {
    "/api/orders/:id": (1001, "alice-demo-order"),
    "/api/notes/:id": (3001, "alice-demo-note"),
    "/api/docs/:id": (4001, "alice-demo-doc"),
    "/api/profiles/:id": (5001, "alice-demo-profile"),
}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_demo_app(directory):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "app.js"), "w") as fh:
        fh.write(APP_JS)
    with open(os.path.join(directory, "app.test.js"), "w") as fh:
        fh.write(APP_TEST_JS)
    return directory


def run_demo(out=None):
    """Full loop on our seeded demo. No target parameter by design."""
    print_line = (out or print)
    t0 = time.time()
    print_line(DEMO_LABEL)
    work = tempfile.mkdtemp(prefix="aegisops-demo-")
    try:
        app_dir = write_demo_app(os.path.join(work, "app"))
        port = _free_port()
        link = idor.ProjectLink(repo_path=app_dir,
                                staging_url=f"http://127.0.0.1:{port}")
        ctx = idor.prove_ownership(link, allow_loopback_lab=True)
        proc, base = idor._run_app(app_dir, port)
        try:
            pool = idor.AccountPool(base)
            alice = pool.add("alice", "alice-lab-pw", "user")
            pool.add("alice2", "alice2-lab-pw", "user")
            bob = pool.add("bob", "bob-lab-pw", "user")
            pool.add("bob2", "bob2-lab-pw", "user")
            pool.add("admin", "admin-lab-pw", "admin")
            pool.add("admin2", "admin2-lab-pw", "admin")
            seeds = {p: {"owner": alice, "attacker": bob,
                         "object_id": oid, "marker": marker}
                     for p, (oid, marker) in SEEDS.items()}
            endpoints, findings = idor.discover_and_confirm(
                ctx, link, pool, seeds)
            # decoys the reader suppressed still get a dynamic check:
            # a false confirmation here would be a demo failure.
            decoy_results = {}
            for path, seed in seeds.items():
                if path == "/api/orders/:id":
                    continue
                f = idor.confirm_idor(ctx, pool, path, alice, bob,
                                      seed["object_id"], seed["marker"])
                decoy_results[path] = f.state
        finally:
            proc.kill(); proc.wait()
        confirmed = [f for f in findings if f.state == "confirmed"]
        t_confirmed = time.time() - t0
        for f in findings:
            print_line(f"[{f.state}] {f.title} — {f.evidence}")
        _c, suppressed = idor.static_candidates(endpoints)
        for e in suppressed:
            print_line(f"[suppressed:{e.suppressed_reason}] "
                       f"{e.method} {e.path}")
        for path, state in sorted(decoy_results.items()):
            print_line(f"[decoy {state}] GET {path}")
        result = {
            "label": DEMO_LABEL,
            "confirmed": [f.title for f in confirmed],
            "decoy_states": decoy_results,
            "decoy_false_confirmations": sum(
                1 for s in decoy_results.values() if s == "confirmed"),
            "suppressed": {f"{e.method} {e.path}": e.suppressed_reason
                           for e in suppressed},
            "time_to_first_confirmed_s": round(t_confirmed, 2),
        }
        if not confirmed:
            result["ok"] = False
            print_line("demo FAILED: seeded BOLA not confirmed")
            return result
        orders_ep = [e for e in endpoints
                     if e.path == "/api/orders/:id"][0]
        fix = idor.generate_fix(app_dir, orders_ep)
        print_line("fix diff:\n" + fix["diff"])
        proof = idor.sandbox_proof(
            link, orders_ep, fix,
            {"owner": alice, "attacker": bob, "object_id": 1001,
             "marker": "alice-demo-order"},
            work, port_old=_free_port(), port_new=_free_port())
        result["proof_steps"] = proof["steps"]
        result["proof_all_pass"] = proof["all_pass"]
        result["total_s"] = round(time.time() - t0, 2)
        result["ok"] = bool(proof["all_pass"]
                            and result["decoy_false_confirmations"] == 0)
        print_line(f"sandbox proof: {proof['steps']} "
                   f"all_pass={proof['all_pass']}")
        print_line(f"time to first confirmed: "
                   f"{result['time_to_first_confirmed_s']}s; "
                   f"decoy false-confirmations: "
                   f"{result['decoy_false_confirmations']}; "
                   f"total: {result['total_s']}s")
        print_line(json.dumps(result, indent=2, sort_keys=True))
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)
