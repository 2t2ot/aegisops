"""AegisOps SaaS server (stdlib): tenant-scoped posture monitoring.

v10 turns the dashboard into a multi-tenant service core:
- Workspaces per tenant: findings, run history, and schedules are
  isolated by tenant; cross-tenant reads return 404.
- API keys: generated once, stored only as sha256 hashes, compared in
  constant time. Auth via the X-Api-Key header.
- Posture history per tenant (score trend = the time-machine data).
- Scheduled runs: per-tenant schedules executed by a scheduler thread
  (demo-scale; the hosted roadmap moves this to a queue + workers).

Storage is JSON files under AEGISOPS_DATA_DIR (default ./aegisops-data)
so the demo runs anywhere with zero dependencies. SAAS-ROADMAP.md maps
this core onto the hosted architecture (Postgres + queue + workers).
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .agent import AegisAgent

DATA_DIR = os.environ.get("AEGISOPS_DATA_DIR", os.path.join(os.getcwd(), "aegisops-data"))
_LOCK = threading.Lock()


def _hash_key(api_key):
    return hashlib.sha256(api_key.encode()).hexdigest()


class TenantStore:
    """JSON-file tenant store: tenants, runs, schedules. Thread-safe."""

    def __init__(self, data_dir=None):
        self.data_dir = data_dir or DATA_DIR
        os.makedirs(os.path.join(self.data_dir, "runs"), exist_ok=True)
        self._path = os.path.join(self.data_dir, "tenants.json")
        self._data = self._load()

    def _load(self):
        if os.path.isfile(self._path):
            try:
                return json.load(open(self._path))
            except Exception:
                pass
        return {"tenants": {}, "schedules": {}}

    def _save(self):
        tmp = self._path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(self._data, fh, indent=2)
        os.replace(tmp, self._path)

    def create_tenant(self, name, branding=None):
        with _LOCK:
            tenant_id = "t_" + secrets.token_hex(6)
            api_key = "ak_" + secrets.token_hex(16)
            self._data["tenants"][tenant_id] = {
                "name": name, "key_hash": _hash_key(api_key),
                "created": time.time(),
                "branding": branding or {"name": name, "logo_text": "🛡",
                                         "color": "#2f6fed"}}
            self._data["schedules"][tenant_id] = []
            self._save()
            return tenant_id, api_key

    def tenant_for_key(self, api_key):
        if not api_key:
            return None
        digest = _hash_key(api_key)
        for tenant_id, tenant in self._data["tenants"].items():
            if hmac.compare_digest(tenant["key_hash"], digest):
                return tenant_id
        return None

    def tenant_info(self, tenant_id):
        t = self._data["tenants"].get(tenant_id)
        if not t:
            return None
        return {"tenant_id": tenant_id, "name": t["name"], "created": t["created"],
                "branding": t.get("branding") or {"name": t["name"], "logo_text": "🛡",
                                                  "color": "#2f6fed"}}

    def update_branding(self, tenant_id, branding):
        with _LOCK:
            t = self._data["tenants"].get(tenant_id)
            if not t:
                return None
            merged = dict(t.get("branding") or {})
            merged.update({k: v for k, v in (branding or {}).items()
                           if k in ("name", "logo_text", "color")})
            t["branding"] = merged
            self._save()
            return merged

    def agency_rollup(self):
        """Agency view: every client tenant, latest score + worst findings."""
        clients = []
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        for tenant_id in self._data["tenants"]:
            runs = self.list_runs(tenant_id)
            info = self.tenant_info(tenant_id)
            worst = []
            latest_score = None
            if runs:
                latest = self.get_run(tenant_id, runs[-1]["run_id"])
                latest_score = runs[-1]["score"]
                if latest:
                    worst = [f["title"] for f in sorted(
                        latest["result"]["findings"],
                        key=lambda f: -sev_rank.get(f.get("severity", ""), 0))[:3]]
            clients.append({"tenant_id": tenant_id, "name": info["name"],
                            "branding": info["branding"], "runs": len(runs),
                            "latest_score": latest_score, "worst_findings": worst,
                            "alerts": len(self.list_alerts(tenant_id))})
        scores = [c["latest_score"] for c in clients if c["latest_score"] is not None]
        return {"clients": clients,
                "agency_score": round(0.5 * min(scores) + 0.5 * (sum(scores) / len(scores))) if scores else None,
                "formula": "round(0.5 * worst client + 0.5 * mean client score)"}

    def save_run(self, tenant_id, result, targets):
        with _LOCK:
            run_id = "run_" + secrets.token_hex(6)
            run_dir = os.path.join(self.data_dir, "runs", tenant_id)
            os.makedirs(run_dir, exist_ok=True)
            counts = {}
            for f in result["findings"]:
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            summary = {"run_id": run_id, "time": time.time(),
                       "targets": list(targets), "score": result["score"],
                       "finding_count": len(result["findings"]), "counts": counts}
            with open(os.path.join(run_dir, run_id + ".json"), "w") as fh:
                json.dump({"summary": summary, "result": result}, fh)
            index_path = os.path.join(run_dir, "index.json")
            index = []
            if os.path.isfile(index_path):
                try:
                    index = json.load(open(index_path))
                except Exception:
                    index = []
            index.append(summary)
            with open(index_path, "w") as fh:
                json.dump(index, fh, indent=2)
            return summary

    def list_runs(self, tenant_id):
        index_path = os.path.join(self.data_dir, "runs", tenant_id, "index.json")
        if os.path.isfile(index_path):
            try:
                return json.load(open(index_path))
            except Exception:
                return []
        return []

    def get_run(self, tenant_id, run_id):
        # Path-traversal guard: run_id/tenant_id are caller-controlled;
        # confine the resolved path to the tenant's run directory.
        run_dir = os.path.realpath(os.path.join(self.data_dir, "runs", tenant_id))
        path = os.path.realpath(os.path.join(run_dir, run_id + ".json"))
        if os.path.commonpath([path, run_dir]) != run_dir:
            return None
        if not os.path.isfile(path):
            return None
        try:
            return json.load(open(path))
        except Exception:
            return None

    def history(self, tenant_id):
        return [{"time": r["time"], "targets": r["targets"], "score": r["score"],
                 "finding_count": r["finding_count"]} for r in self.list_runs(tenant_id)]

    def add_schedule(self, tenant_id, url, interval_seconds, passive=False,
                     webhook_url=None, email=None):
        with _LOCK:
            schedule = {"schedule_id": "sch_" + secrets.token_hex(4), "url": url,
                        "interval_seconds": int(interval_seconds),
                        "passive": bool(passive), "last_run": 0,
                        "webhook_url": webhook_url, "email": email}
            self._data["schedules"].setdefault(tenant_id, []).append(schedule)
            self._save()
            return schedule

    def save_alert(self, tenant_id, alert):
        with _LOCK:
            run_dir = os.path.join(self.data_dir, "runs", tenant_id)
            os.makedirs(run_dir, exist_ok=True)
            path = os.path.join(run_dir, "alerts.json")
            alerts = []
            if os.path.isfile(path):
                try:
                    alerts = json.load(open(path))
                except Exception:
                    alerts = []
            alerts.append(alert)
            with open(path, "w") as fh:
                json.dump(alerts, fh, indent=2)
            return alert

    def list_alerts(self, tenant_id):
        path = os.path.join(self.data_dir, "runs", tenant_id, "alerts.json")
        if os.path.isfile(path):
            try:
                return json.load(open(path))
            except Exception:
                return []
        return []

    def list_schedules(self, tenant_id):
        return list(self._data["schedules"].get(tenant_id, []))

    def delete_schedule(self, tenant_id, schedule_id):
        with _LOCK:
            before = self._data["schedules"].get(tenant_id, [])
            after = [s for s in before if s["schedule_id"] != schedule_id]
            self._data["schedules"][tenant_id] = after
            self._save()
            return len(after) < len(before)

    def due_schedules(self, now=None):
        now = now or time.time()
        due = []
        for tenant_id, schedules in self._data["schedules"].items():
            for s in schedules:
                if now - s.get("last_run", 0) >= s["interval_seconds"]:
                    due.append((tenant_id, s))
        return due

    def mark_schedule_run(self, tenant_id, schedule_id, when=None):
        with _LOCK:
            for s in self._data["schedules"].get(tenant_id, []):
                if s["schedule_id"] == schedule_id:
                    s["last_run"] = when or time.time()
            self._save()


STORE = TenantStore()


def retest_run(store, tenant_id, run_id, target):
    """Auto-retest: verify a stored run's findings against a post-fix target.

    Returns {verification, score_before, score_after, comment} and stores
    the verification comment artifact in the tenant workspace.
    """
    from .prloop import verification_comment
    run = store.get_run(tenant_id, run_id)
    if run is None:
        return None
    result = run["result"]
    agent = AegisAgent([target], log=lambda *_: None, seed=42)
    agent.findings = list(result["findings"])
    agent.targets = [target]
    verification = agent.verify_against([target])
    after = AegisAgent([target], log=lambda *_: None, seed=42).run()
    comment = verification_comment(result["score"], after["score"], verification)
    record = {"run_id": run_id, "target": target, "time": time.time(),
              "score_before": result["score"], "score_after": after["score"],
              "resolved": verification["resolved"],
              "still_open": verification["still_open"],
              "new": verification["new"], "comment": comment}
    run_dir = os.path.join(store.data_dir, "runs", tenant_id)
    os.makedirs(run_dir, exist_ok=True)
    path = os.path.join(run_dir, "verifications.json")
    records = []
    if os.path.isfile(path):
        try:
            records = json.load(open(path))
        except Exception:
            records = []
    records.append(record)
    with open(path, "w") as fh:
        json.dump(records, fh, indent=2)
    return record


def _tenant_history_results(store, tenant_id):
    results = []
    for summary in store.list_runs(tenant_id):
        run = store.get_run(tenant_id, summary["run_id"])
        if run:
            results.append(run["result"])
    return results


def run_scheduled_once(store=None):
    """Execute all due schedules once; fire regression alerts.

    Returns executed summaries (with alert info when an alert fired).
    """
    from .alerts import detect_regressions, build_alert, slack_payload, email_artifact, send_webhook
    store = store or STORE
    executed = []
    for tenant_id, schedule in store.due_schedules():
        history = _tenant_history_results(store, tenant_id)
        result = AegisAgent([schedule["url"]], log=lambda *_: None,
                            passive=schedule.get("passive", False)).run()
        summary = store.save_run(tenant_id, result, [schedule["url"]])
        store.mark_schedule_run(tenant_id, schedule["schedule_id"])
        detected = detect_regressions(result["findings"], history)
        entry = {"tenant_id": tenant_id, **summary}
        if detected["regressions"] or detected["new_critical_high"]:
            info = store.tenant_info(tenant_id) or {}
            alert = build_alert(info.get("name", tenant_id), schedule["url"],
                                result["score"], detected)
            alert["email_artifact"] = email_artifact(
                alert, schedule.get("email") or "security@example.com")
            if schedule.get("webhook_url"):
                ok, status = send_webhook(schedule["webhook_url"], slack_payload(alert))
                alert["webhook"] = {"url": schedule["webhook_url"], "ok": ok, "status": status}
            store.save_alert(tenant_id, alert)
            entry["alert"] = {"regressions": alert["regressions"],
                              "new_critical_high": alert["new_critical_high"]}
        executed.append(entry)
    return executed


def _scheduler_loop(stop_event, interval=1.0):
    while not stop_event.wait(interval):
        try:
            run_scheduled_once()
        except Exception:
            pass  # demo scheduler: never take the server down


PAGE = """<!doctype html><html><head><meta charset=utf-8><title>AegisOps — Live Web Posture Agent</title>
<style>body{font-family:system-ui;background:#0b1220;color:#e6edf3;margin:2rem;max-width:1100px}
.card{background:#131c30;border:1px solid #26324d;border-radius:12px;padding:1rem;margin:1rem 0}
.sev-critical{color:#ff6b6b}.sev-high{color:#ffa94d}.sev-medium{color:#ffd43b}.sev-low{color:#8ce99a}
input{padding:.5rem;border-radius:8px;border:1px solid #26324d;background:#0b1220;color:#e6edf3}
button{padding:.5rem 1rem;border-radius:8px;border:0;background:#2f6fed;color:#fff;cursor:pointer}
pre{white-space:pre-wrap;font-size:.85em;color:#9db2d5}small{color:#9db2d5}
table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #26324d;padding:.4rem;text-align:left}
.plans{display:flex;gap:1rem}.plan{flex:1;background:#0d1628;border:1px solid #26324d;border-radius:12px;padding:1rem}
.price{font-size:1.8rem;font-weight:800}</style></head><body>
<h1>🛡 AegisOps — Live Web Posture Agent</h1>
<p>Tenant-scoped posture monitoring: probe → prioritize → fix → verify → drift-watch.</p>
<div class=card><h2>Workspace</h2>
<input id=tenantName placeholder="Workspace name"> <button onclick=createTenant()>Create workspace</button>
<p><small>API key (shown once — stored hashed server-side):</small></p>
<input id=apiKey style="width:60%" placeholder="ak_…"> <button onclick=loadHistory()>Load history</button>
<div id=tenantOut></div></div>
<div class=card><h2>Run agent</h2>
<input id=u value="http://127.0.0.1:8765" style="width:55%">
<select id=mode><option value="safe">Safe Mode (passive only)</option><option value="deep">Deep Mode (full probes)</option></select>
<button onclick=run()>Run agent</button>
<p><small>Safe Mode is the default for new targets: headers/TLS/public files only, zero attack-shaped requests.
Deep Mode runs the full probe suite and requires domain-ownership verification (DNS TXT or
/.well-known/aegisops-verification.txt) for non-loopback targets.</small></p>
<input id=ownToken style="width:60%" placeholder="ownership token (Deep Mode, non-loopback)">
<div id=out></div></div>
<div class=card><h2>Posture history (time machine)</h2><div id=history><small>Load a workspace to see its score trend.</small></div></div>
<div class=card><h2>Plans / SaaS</h2>
<p><small>Tenant isolation, API keys, history, and scheduled runs are implemented in this local server.
Hosted launch (queue + workers + billing) is mapped in SAAS-ROADMAP.md.</small></p>
<div class=plans>
<div class=plan><h3>Starter</h3><div class=price>$29<span style="font-size:.9rem">/mo</span></div><p>1 site · weekly drift runs · SARIF + patch exports</p></div>
<div class=plan><h3>Growth</h3><div class=price>$79<span style="font-size:.9rem">/mo</span></div><p>5 sites · daily drift · attack-path graph · evidence bundles</p></div>
<div class=plan><h3>Agency</h3><div class=price>$199<span style="font-size:.9rem">/mo</span></div><p>25 sites · hourly drift · estate rollups · compliance reports</p></div>
</div></div>
<script>
function key(){return document.getElementById('apiKey').value.trim();}
async function createTenant(){
  const r = await fetch('/api/tenants', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({name: document.getElementById('tenantName').value || 'My workspace'})});
  const d = await r.json();
  document.getElementById('apiKey').value = d.api_key;
  document.getElementById('tenantOut').innerHTML = '<p>Workspace <b>'+d.tenant_id+'</b> created. Key saved into the field above — copy it now, it is shown once.</p>';
  loadHistory();
}
async function run(){
  document.getElementById('out').innerHTML='<p>Agent working…</p>';
  const r = await fetch('/api/run', {method:'POST',
    headers:{'Content-Type':'application/json','X-Api-Key':key()},
    body: JSON.stringify({url: document.getElementById('u').value,
      mode: document.getElementById('mode').value,
      ownership_token: document.getElementById('ownToken').value || null})});
  const d = await r.json();
  if (d.error){ document.getElementById('out').innerHTML = '<p>'+d.error+'</p>'; return; }
  let h = '<h3>Posture score: '+d.score+'/100 · run '+d.run_id+'</h3>';
  h += '<pre>'+d.trace.map(t=>'['+t.phase+'] '+t.message).join('\\n')+'</pre>';
  h += d.findings.map(f=>'<p><b class=sev-'+f.severity+'>'+f.severity.toUpperCase()+'</b> '+f.title+'<br><small>'+f.target+' — '+f.fix+'</small></p>').join('');
  document.getElementById('out').innerHTML = h;
  loadHistory();
}
async function loadHistory(){
  const r = await fetch('/api/history', {headers:{'X-Api-Key':key()}});
  const d = await r.json();
  if (d.error){ document.getElementById('history').innerHTML = '<small>'+d.error+'</small>'; return; }
  if (!d.history.length){ document.getElementById('history').innerHTML = '<small>No runs yet.</small>'; return; }
  document.getElementById('history').innerHTML = '<table><tr><th>Time</th><th>Target</th><th>Score</th><th>Findings</th></tr>' +
    d.history.map(h=>'<tr><td>'+new Date(h.time*1000).toLocaleTimeString()+'</td><td>'+h.targets.join(', ')+'</td><td>'+h.score+'/100</td><td>'+h.finding_count+'</td></tr>').join('') + '</table>';
}
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def _tenant(self):
        return STORE.tenant_for_key(self.headers.get("X-Api-Key", ""))

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(PAGE.encode())
            return
        tenant_id = self._tenant()
        if not tenant_id:
            self._json(401, {"error": "valid X-Api-Key required"})
            return
        if path == "/api/tenants/me":
            self._json(200, STORE.tenant_info(tenant_id))
        elif path == "/api/runs":
            self._json(200, {"runs": STORE.list_runs(tenant_id)})
        elif path.startswith("/api/runs/"):
            run = STORE.get_run(tenant_id, path.rsplit("/", 1)[-1])
            if run is None:
                self._json(404, {"error": "run not found in this workspace"})
            else:
                self._json(200, run)
        elif path == "/api/history":
            self._json(200, {"history": STORE.history(tenant_id)})
        elif path == "/api/schedules":
            self._json(200, {"schedules": STORE.list_schedules(tenant_id)})
        elif path == "/api/alerts":
            self._json(200, {"alerts": STORE.list_alerts(tenant_id)})
        elif path == "/api/findings":
            qs = parse_qs(parsed.query)
            runs = STORE.list_runs(tenant_id)
            run_id = (qs.get("run_id") or [runs[-1]["run_id"] if runs else ""])[0]
            run = STORE.get_run(tenant_id, run_id) if run_id else None
            if run is None:
                self._json(404, {"error": "no run found"})
            else:
                self._json(200, {"run_id": run_id, "score": run["result"]["score"],
                                 "findings": run["result"]["findings"]})
        elif path == "/api/agency/rollup":
            self._json(200, STORE.agency_rollup())
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/tenants":
            name = (self._body().get("name") or "workspace")[:80]
            tenant_id, api_key = STORE.create_tenant(name)
            self._json(201, {"tenant_id": tenant_id, "api_key": api_key,
                             "note": "API key shown once; stored hashed server-side."})
            return
        tenant_id = self._tenant()
        if not tenant_id:
            self._json(401, {"error": "valid X-Api-Key required"})
            return
        if path in ("/api/run", "/api/scan"):
            data = self._body()
            url = data.get("url", "")
            if not url.startswith("http"):
                self._json(400, {"error": "url required"})
                return
            mode = data.get("mode") or ("safe" if data.get("passive") else "deep")
            result = AegisAgent([url], log=lambda *_: None, mode=mode,
                                ownership_token=data.get("ownership_token"),
                                seed=42).run()
            summary = STORE.save_run(tenant_id, result, [url])
            self._json(200, {"run_id": summary["run_id"], "score": result["score"],
                             "findings": result["findings"], "trace": result["trace"],
                             "actions": result["actions"]})
        elif path == "/api/fix":
            from .prloop import build_fix_patch, build_pr_body, pr_branch_name
            data = self._body()
            run = STORE.get_run(tenant_id, data.get("run_id", ""))
            if run is None:
                self._json(404, {"error": "run not found"})
                return
            result = run["result"]
            self._json(200, {"branch": pr_branch_name(result),
                             "patch": build_fix_patch(result),
                             "pr_body": build_pr_body(result),
                             "actions": result["actions"]})
        elif path == "/api/retest":
            data = self._body()
            record = retest_run(STORE, tenant_id, data.get("run_id", ""),
                                data.get("target", ""))
            if record is None:
                self._json(404, {"error": "run not found"})
            else:
                self._json(200, record)
        elif path == "/api/webhooks/deploy":
            # Auto-retest on deploy: GitHub push / CI event → retest the
            # tenant's latest run for the target → verification comment.
            data = self._body()
            target = data.get("target") or ""
            runs = [r for r in STORE.list_runs(tenant_id) if target in r["targets"]]
            if not target or not runs:
                self._json(400, {"error": "target with a prior run required"})
                return
            record = retest_run(STORE, tenant_id, runs[-1]["run_id"], target)
            self._json(200, {"event": "deploy-retest", **record})
        elif path == "/api/branding":
            branding = STORE.update_branding(tenant_id, self._body())
            self._json(200, {"branding": branding})
        elif path == "/api/schedules":
            data = self._body()
            schedule = STORE.add_schedule(tenant_id, data.get("url", ""),
                                          data.get("interval_seconds", 86400),
                                          bool(data.get("passive")),
                                          webhook_url=data.get("webhook_url"),
                                          email=data.get("email"))
            self._json(201, schedule)
        else:
            self._json(404, {"error": "not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        tenant_id = self._tenant()
        if not tenant_id:
            self._json(401, {"error": "valid X-Api-Key required"})
            return
        if path.startswith("/api/schedules/"):
            ok = STORE.delete_schedule(tenant_id, path.rsplit("/", 1)[-1])
            self._json(200 if ok else 404, {"deleted": ok})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, *a):
        pass


def serve(port=8790, with_scheduler=True):
    server = ThreadingHTTPServer(("127.0.0.1", port), H)
    stop = threading.Event()
    if with_scheduler:
        threading.Thread(target=_scheduler_loop, args=(stop,), daemon=True).start()
    return server, stop


if __name__ == "__main__":
    print("AegisOps SaaS server: http://127.0.0.1:8790")
    server, _stop = serve()
    server.serve_forever()
