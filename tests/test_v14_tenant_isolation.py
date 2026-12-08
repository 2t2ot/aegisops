"""AegisOps v14 tests (PR-2): multi-tenant isolation, agency scoping,
roles, and API-key scope enforcement — store level and HTTP API level.
"""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import server as server_mod


def fake_result(score=42, title="Weak TLS"):
    return {"score": score,
            "findings": [{"severity": "high", "title": title,
                          "check": "tls", "target": "http://x.example",
                          "evidence": "e", "fix": "f"}],
            "trace": [], "actions": []}


class StoreIsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = server_mod.TenantStore(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_legacy_store_migrates_with_safe_defaults(self):
        legacy = {"tenants": {"t_old": {
            "name": "Old Co", "key_hash": server_mod._hash_key("ak_legacy"),
            "created": 1.0,
            "branding": {"name": "Old Co", "logo_text": "O", "color": "#111"}}},
            "schedules": {"t_old": []}}
        data_dir = os.path.join(self.tmp.name, "legacy-data")
        os.makedirs(data_dir)
        with open(os.path.join(data_dir, "tenants.json"), "w") as fh:
            json.dump(legacy, fh)
        store = server_mod.TenantStore(data_dir)
        auth = store.authenticate("ak_legacy")
        self.assertIsNotNone(auth)
        self.assertEqual(auth.role, "owner")
        self.assertEqual(auth.scopes, {"read", "scan", "admin"})
        self.assertIsNone(auth.agency_id)  # no agency access by default
        self.assertEqual(store.tenant_for_key("ak_legacy"), "t_old")
        with self.assertRaises(PermissionError):
            store.agency_rollup(auth)

    def test_rollup_requires_auth(self):
        with self.assertRaises(PermissionError):
            self.store.agency_rollup()

    def test_rollup_scoped_to_callers_agency(self):
        agency_x = self.store.create_agency("Agency X")
        agency_y = self.store.create_agency("Agency Y")
        a1, key_a1 = self.store.create_tenant("A1", agency_id=agency_x)
        a2, _ = self.store.create_tenant("A2", agency_id=agency_x)
        b1, key_b1 = self.store.create_tenant("B1", agency_id=agency_y)
        outsider, key_out = self.store.create_tenant("Outsider")
        for tid in (a1, a2, b1, outsider):
            self.store.save_run(tid, fake_result(), ["http://x.example"])

        rollup_x = self.store.agency_rollup(self.store.authenticate(key_a1))
        self.assertEqual(rollup_x["agency_id"], agency_x)
        self.assertEqual({c["tenant_id"] for c in rollup_x["clients"]}, {a1, a2})

        rollup_y = self.store.agency_rollup(self.store.authenticate(key_b1))
        self.assertEqual({c["tenant_id"] for c in rollup_y["clients"]}, {b1})

        with self.assertRaises(PermissionError):
            self.store.agency_rollup(self.store.authenticate(key_out))

    def test_rollup_denied_for_non_admin_member(self):
        agency = self.store.create_agency("Agency X")
        tid, _key = self.store.create_tenant("Member", agency_id=agency)
        _kid, analyst_key = self.store.add_api_key(tid, role="analyst")
        _kid, admin_no_scope = self.store.add_api_key(
            tid, role="admin", scopes=["read", "scan"])
        for key in (analyst_key, admin_no_scope):
            with self.assertRaises(PermissionError):
                self.store.agency_rollup(self.store.authenticate(key))

    def test_role_default_scopes(self):
        tid, _ = self.store.create_tenant("Acme")
        _kid, auditor = self.store.add_api_key(tid, role="auditor")
        auth = self.store.authenticate(auditor)
        self.assertEqual(auth.scopes, {"read"})
        self.assertFalse(auth.has_scope("scan"))
        _kid, analyst = self.store.add_api_key(tid, role="analyst")
        self.assertEqual(self.store.authenticate(analyst).scopes,
                         {"read", "scan"})

    def test_invalid_role_or_scope_rejected(self):
        tid, _ = self.store.create_tenant("Acme")
        with self.assertRaises(ValueError):
            self.store.add_api_key(tid, role="superuser")
        with self.assertRaises(ValueError):
            self.store.add_api_key(tid, role="analyst", scopes=["root"])
        with self.assertRaises(ValueError):
            self.store.create_tenant("Bad", role="nobody")

    def test_cross_tenant_store_reads_isolated(self):
        tid_a, _ = self.store.create_tenant("A")
        tid_b, _ = self.store.create_tenant("B")
        summary = self.store.save_run(tid_a, fake_result(), ["http://a.example"])
        self.store.save_alert(tid_a, {"title": "regression"})
        schedule = self.store.add_schedule(tid_a, "http://a.example", 60)
        self.assertIsNone(self.store.get_run(tid_b, summary["run_id"]))
        self.assertEqual(self.store.list_runs(tid_b), [])
        self.assertEqual(self.store.history(tid_b), [])
        self.assertEqual(self.store.list_alerts(tid_b), [])
        self.assertEqual(self.store.list_schedules(tid_b), [])
        self.assertFalse(self.store.delete_schedule(tid_b, schedule["schedule_id"]))
        self.assertEqual(len(self.store.list_alerts(tid_a)), 1)

    def test_assign_unknown_agency_or_tenant_refused(self):
        tid, _ = self.store.create_tenant("A")
        self.assertFalse(self.store.assign_tenant_agency(tid, "ag_missing"))
        agency = self.store.create_agency("X")
        self.assertFalse(self.store.assign_tenant_agency("t_missing", agency))
        self.assertTrue(self.store.assign_tenant_agency(tid, agency))
        self.assertEqual(self.store.agency_members(agency), [tid])


class HttpIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = server_mod.TenantStore(cls.tmp.name)
        cls._old_store = server_mod.STORE
        server_mod.STORE = cls.store
        cls.server, cls.stop = server_mod.serve(port=0, with_scheduler=False)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        server_mod.STORE = cls._old_store
        cls.tmp.cleanup()

    def call(self, method, path, body=None, key=None):
        req = urllib.request.Request(self.base + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("X-Api-Key", key)
        try:
            with urllib.request.urlopen(req, data=data, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def make_tenant(self, name="Acme"):
        status, body = self.call("POST", "/api/tenants", {"name": name})
        self.assertEqual(status, 201)
        return json.loads(body)

    def test_rollup_endpoint_forbidden_for_legacy_key(self):
        tenant = self.make_tenant("Solo")
        status, _ = self.call("GET", "/api/agency/rollup", key=tenant["api_key"])
        self.assertEqual(status, 403)

    def test_agency_flow_and_rollup_scoping(self):
        admin = self.make_tenant("AgencyAdmin")
        member = self.make_tenant("ClientCo")
        outsider = self.make_tenant("OutsiderCo")
        self.store.save_run(member["tenant_id"], fake_result(30),
                            ["http://client.example"])
        self.store.save_run(outsider["tenant_id"], fake_result(90),
                            ["http://outsider.example"])
        status, body = self.call("POST", "/api/agencies", {"name": "Agency X"},
                                 key=admin["api_key"])
        self.assertEqual(status, 201)
        agency_id = json.loads(body)["agency_id"]
        # Non-admin (outsider has no agency) cannot add members.
        status, _ = self.call("POST", "/api/agency/members",
                              {"tenant_id": member["tenant_id"]},
                              key=outsider["api_key"])
        self.assertEqual(status, 403)
        status, _ = self.call("POST", "/api/agency/members",
                              {"tenant_id": member["tenant_id"]},
                              key=admin["api_key"])
        self.assertEqual(status, 200)
        status, body = self.call("GET", "/api/agency/rollup",
                                 key=admin["api_key"])
        self.assertEqual(status, 200)
        rollup = json.loads(body)
        self.assertEqual(rollup["agency_id"], agency_id)
        self.assertEqual({c["tenant_id"] for c in rollup["clients"]},
                         {admin["tenant_id"], member["tenant_id"]})
        # The member's own owner key is also agency-admin for agency X,
        # but the outsider remains locked out entirely.
        status, _ = self.call("GET", "/api/agency/rollup", key=outsider["api_key"])
        self.assertEqual(status, 403)

    def test_read_only_key_cannot_scan_or_administer(self):
        tenant = self.make_tenant("Scoped")
        _kid, ro_key = self.store.add_api_key(tenant["tenant_id"], role="auditor")
        status, _ = self.call("GET", "/api/runs", key=ro_key)
        self.assertEqual(status, 200)
        for method, path, body in (
                ("POST", "/api/run", {"url": "http://127.0.0.1:9"}),
                ("POST", "/api/schedules", {"url": "http://a.example"}),
                ("POST", "/api/branding", {"name": "New"}),
                ("POST", "/api/retest", {"run_id": "run_x", "target": "http://a.example"}),
                ("DELETE", "/api/schedules/sch_x", None)):
            status, resp = self.call(method, path, body, key=ro_key)
            self.assertEqual(status, 403, (method, path, resp))

    def test_scan_key_without_admin_scope(self):
        tenant = self.make_tenant("Scanner")
        _kid, scan_key = self.store.add_api_key(tenant["tenant_id"], role="analyst")
        status, _ = self.call("POST", "/api/schedules",
                              {"url": "http://a.example", "interval_seconds": 60},
                              key=scan_key)
        self.assertEqual(status, 201)
        status, _ = self.call("POST", "/api/branding", {"name": "New"}, key=scan_key)
        self.assertEqual(status, 403)
        status, _ = self.call("GET", "/api/agency/rollup", key=scan_key)
        self.assertEqual(status, 403)

    def test_key_minting_endpoint(self):
        tenant = self.make_tenant("Minter")
        status, body = self.call("POST", "/api/keys", {"role": "auditor"},
                                 key=tenant["api_key"])
        self.assertEqual(status, 201)
        minted = json.loads(body)
        status, _ = self.call("GET", "/api/runs", key=minted["api_key"])
        self.assertEqual(status, 200)
        status, _ = self.call("POST", "/api/run", {"url": "http://127.0.0.1:9"},
                              key=minted["api_key"])
        self.assertEqual(status, 403)
        # The read-only key cannot mint further keys.
        status, _ = self.call("POST", "/api/keys", {"role": "owner"},
                              key=minted["api_key"])
        self.assertEqual(status, 403)
        status, _ = self.call("POST", "/api/keys", {"role": "root"},
                              key=tenant["api_key"])
        self.assertEqual(status, 400)

    def test_me_reports_role_scopes_agency(self):
        tenant = self.make_tenant("MeCo")
        status, body = self.call("GET", "/api/tenants/me", key=tenant["api_key"])
        info = json.loads(body)
        self.assertEqual(info["role"], "owner")
        self.assertEqual(info["scopes"], ["admin", "read", "scan"])
        self.assertIsNone(info["agency_id"])

    def test_cross_tenant_id_guessing_returns_404(self):
        victim = self.make_tenant("Victim")
        attacker = self.make_tenant("Attacker")
        summary = self.store.save_run(victim["tenant_id"], fake_result(),
                                      ["http://victim.example"])
        self.store.save_alert(victim["tenant_id"], {"title": "secret"})
        schedule = self.store.add_schedule(victim["tenant_id"],
                                           "http://victim.example", 60)
        run_id = summary["run_id"]
        probes = [
            ("GET", f"/api/runs/{run_id}", None),
            ("GET", f"/api/findings?run_id={run_id}", None),
            ("POST", "/api/fix", {"run_id": run_id}),
            ("POST", "/api/retest", {"run_id": run_id,
                                     "target": "http://victim.example"}),
            ("DELETE", f"/api/schedules/{schedule['schedule_id']}", None),
        ]
        for method, path, body in probes:
            status, resp = self.call(method, path, body, key=attacker["api_key"])
            self.assertEqual(status, 404, (method, path, resp))
            self.assertNotIn("victim.example", resp)
        for path in ("/api/runs", "/api/history", "/api/alerts", "/api/schedules"):
            status, body = self.call("GET", path, key=attacker["api_key"])
            self.assertEqual(status, 200)
            self.assertNotIn("victim.example", body)
        # Victim data untouched.
        status, _ = self.call("GET", f"/api/runs/{run_id}", key=victim["api_key"])
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
