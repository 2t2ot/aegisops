"""SaaS proof: tenant isolation, agency rollup + branding, scheduled
monitoring with a seeded regression firing a webhook alert, and
deploy-webhook auto-retest. Receipt: saas-demo-receipt.json."""
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from aegisops.server import TenantStore, run_scheduled_once, retest_run
from aegisops.agent import AegisAgent

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECEIVED = []


class WebhookReceiver(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        RECEIVED.append(json.loads(self.rfile.read(n) or b"{}"))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    tmp = tempfile.mkdtemp(prefix="aegisops-saas-")
    store = TenantStore(tmp)
    weak = serve(WeakHandler, 8785)
    fixed = serve(FixedHandler, 8786)
    receiver = serve(WebhookReceiver, 8787)
    try:
        # Three client tenants (agency demo) with branding.
        tenants = {}
        for name, color in (("Bakery Co", "#e8590c"), ("Law Firm LLP", "#1971c2"),
                            ("Shop Local", "#2f9e44")):
            tid, key = store.create_tenant(name, branding={"name": name,
                                                           "logo_text": name[0],
                                                           "color": color})
            tenants[name] = (tid, key)
        bakery = tenants["Bakery Co"][0]

        # Tenant A runs weak; tenant B runs fixed. Isolation: B cannot read A's run.
        run_a = store.save_run(bakery, AegisAgent(["http://127.0.0.1:8785"],
                                                  log=lambda *_: None, seed=42).run(),
                               ["http://127.0.0.1:8785"])
        law = tenants["Law Firm LLP"][0]
        store.save_run(law, AegisAgent(["http://127.0.0.1:8786"],
                                       log=lambda *_: None, seed=42).run(),
                       ["http://127.0.0.1:8786"])
        cross_read = store.get_run(law, run_a["run_id"])
        key_ok = store.tenant_for_key(tenants["Bakery Co"][1]) == bakery
        key_bad = store.tenant_for_key("ak_wrong") is None
        hashed = "ak_" not in open(os.path.join(tmp, "tenants.json")).read()
        print("isolation cross-read blocked:", cross_read is None,
              "| key auth:", key_ok, "| wrong key rejected:", key_bad,
              "| keys hashed at rest:", hashed)

        # Monitoring: schedule Bakery on the estate; seed history weak ->
        # fixed (closed) -> weak again (regression) -> alert fires.
        store.add_schedule(bakery, "http://127.0.0.1:8785", 0,
                           webhook_url="http://127.0.0.1:8787/hook",
                           email="ops@bakery.example")
        # History: fixed run closes the findings...
        store.save_run(bakery, AegisAgent(["http://127.0.0.1:8786"],
                                          log=lambda *_: None, seed=42).run(),
                       ["http://127.0.0.1:8785"])
        # ...then the scheduled run hits the weak estate again: regression.
        executed = run_scheduled_once(store)
        alerts = store.list_alerts(bakery)
        print("scheduled executed:", len(executed),
              "| alerts:", len(alerts),
              "| webhook payloads received:", len(RECEIVED))
        if alerts:
            print("regressions:", len(alerts[0]["regressions"]),
                  "| webhook ok:", alerts[0].get("webhook", {}).get("ok"))

        # Deploy webhook auto-retest: retest Bakery's first run vs fixed.
        record = retest_run(store, bakery, run_a["run_id"], "http://127.0.0.1:8786")
        print("deploy retest:", record["score_before"], "->", record["score_after"],
              "| resolved:", len(record["resolved"]), "still open:", len(record["still_open"]))

        # v14: the rollup is agency-scoped — group the three clients
        # into one agency and read it as an agency-admin member.
        agency_id = store.create_agency("Demo Agency")
        for tid, _key in tenants.values():
            store.assign_tenant_agency(tid, agency_id)
        rollup = store.agency_rollup(store.authenticate(tenants["Bakery Co"][1]))
        print("agency score:", rollup["agency_score"], "| clients:", len(rollup["clients"]))

        receipt = {
            "tenants": {name: {"tenant_id": tid} for name, (tid, _k) in tenants.items()},
            "isolation_cross_read_blocked": cross_read is None,
            "key_auth_ok": key_ok, "wrong_key_rejected": key_bad,
            "keys_hashed_at_rest": hashed,
            "monitoring_alerts": len(alerts),
            "regressions_fired": len(alerts[0]["regressions"]) if alerts else 0,
            "webhook_payloads_received": len(RECEIVED),
            "webhook_text_sample": RECEIVED[0]["text"] if RECEIVED else "",
            "deploy_retest": {"score_before": record["score_before"],
                              "score_after": record["score_after"],
                              "resolved": len(record["resolved"]),
                              "still_open": len(record["still_open"]),
                              "new": len(record["new"])},
            "agency_rollup": rollup,
        }
        with open(os.path.join(ROOT, "saas-demo-receipt.json"), "w") as fh:
            json.dump(receipt, fh, indent=2)
    finally:
        weak.shutdown(); fixed.shutdown(); receiver.shutdown()


if __name__ == "__main__":
    main()
