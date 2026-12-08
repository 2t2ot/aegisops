"""v14 confidence rubric, fingerprint stability, lifecycle transitions,
and evidence redaction (planted secrets)."""
import json
import os
import tempfile
import unittest

from aegisops import evidence as ev
from aegisops import lifecycle as lc


def _finding(**kw):
    f = {"check": "exposed-files", "severity": "critical",
         "title": "Sensitive file publicly reachable: /.env",
         "target": "http://x.example/.env", "evidence": "HTTP 200"}
    f.update(kw)
    return f


def _bundle(statuses=(200,)):
    exchanges = [{"method": "GET", "url": "http://x.example/.env",
                  "request_headers": {}, "request_body": "",
                  "status": s, "response_headers": {},
                  "response_body": "body"} for s in statuses]
    return {"exchanges": exchanges, "reproduce": ["curl -i http://x.example/.env"]}


class FingerprintTests(unittest.TestCase):
    def test_stable_under_volatile_noise(self):
        a = _finding(target="http://x.example/.env?session=abc123&ts=1796747717",
                     evidence="HTTP 200 at 2026-12-08T18:00:00Z id 0123456789abcdef0123")
        b = _finding(target="http://X.example/.env?ts=1799999999&session=zzz999",
                     evidence="HTTP 200 at 2026-12-09T01:02:03Z id fedcba9876543210fedc")
        self.assertEqual(lc.finding_fingerprint(a), lc.finding_fingerprint(b))

    def test_different_detector_different_fingerprint(self):
        a = _finding()
        b = _finding(check="cors")
        self.assertNotEqual(lc.finding_fingerprint(a), lc.finding_fingerprint(b))

    def test_different_target_different_fingerprint(self):
        a = _finding()
        b = _finding(target="http://x.example/.git/config")
        self.assertNotEqual(lc.finding_fingerprint(a), lc.finding_fingerprint(b))

    def test_query_param_order_irrelevant(self):
        a = _finding(target="http://x.example/p?b=2&a=1")
        b = _finding(target="http://x.example/p?a=1&b=2")
        self.assertEqual(lc.finding_fingerprint(a), lc.finding_fingerprint(b))


class ConfidenceTests(unittest.TestCase):
    def test_high_requires_differential_and_reproduction(self):
        f = _finding(evidenceBundle=_bundle((200, 403)), reproduced=True,
                     config_evidence="config twin")
        level, score, reasons = lc.compute_confidence(f, seen_count=2)
        self.assertEqual(level, "High")
        self.assertGreaterEqual(score, 5)
        self.assertTrue(any("differential" in r for r in reasons))

    def test_single_signal_is_low_or_medium(self):
        f = _finding(evidenceBundle=_bundle((200,)))
        level, score, _r = lc.compute_confidence(f, seen_count=1)
        self.assertIn(level, ("Low", "Medium"))
        self.assertNotEqual(level, "High")

    def test_no_evidence_is_low(self):
        level, score, _r = lc.compute_confidence(_finding(evidence=""), seen_count=1)
        self.assertEqual(level, "Low")

    def test_fp_pattern_caps_low_and_inconclusive(self):
        f = _finding(title="security-headers posture inconclusive",
                     evidence="initial GET: HTTP 403 looks like a bot-block/challenge response; header posture not measured",
                     evidenceBundle=_bundle((200, 403)), reproduced=True)
        level, _s, reasons = lc.compute_confidence(f, seen_count=3)
        self.assertEqual(level, "Low")
        self.assertEqual(lc.initial_state(f, seen_count=3), lc.INCONCLUSIVE)

    def test_confirmed_state_needs_differential_plus_reproduced(self):
        f = _finding(evidenceBundle=_bundle((200, 403)))
        self.assertEqual(lc.initial_state(f, seen_count=1), lc.UNCONFIRMED)
        self.assertEqual(lc.initial_state(f, seen_count=2), lc.CONFIRMED)

    def test_annotate_attaches_fields(self):
        f = lc.annotate_finding(_finding(evidenceBundle=_bundle()))
        self.assertEqual(len(f["fingerprint"]), 32)
        self.assertIn(f["confidence"], ("High", "Medium", "Low"))
        self.assertIn(f["verification_state"], lc.VERIFICATION_STATES)


class LifecycleStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "lifecycle.json")
        self.store = lc.FindingLifecycleStore(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_seen_then_resolved_then_reopened_regression(self):
        f1 = _finding(evidenceBundle=_bundle())
        s1 = self.store.reconcile_run([f1], run_id="run_1", now=1000.0)
        fp = f1["fingerprint"]
        self.assertEqual(s1["new"], [fp])
        rec = self.store.get(fp)
        self.assertEqual(rec["first_seen"], 1000.0)
        self.assertEqual(rec["seen_count"], 1)

        s2 = self.store.reconcile_run([], run_id="run_2", now=2000.0)
        self.assertEqual(s2["resolved"], [fp])
        self.assertEqual(self.store.get(fp)["verification_state"], lc.RESOLVED)

        f3 = _finding(evidenceBundle=_bundle())
        s3 = self.store.reconcile_run([f3], run_id="run_3", now=3000.0)
        self.assertEqual(s3["reopened"], [fp])
        rec = self.store.get(fp)
        self.assertEqual(rec["verification_state"], lc.REOPENED)
        self.assertEqual(f3["verification_state"], lc.REOPENED)
        self.assertEqual(rec["first_seen"], 1000.0)
        self.assertEqual(rec["last_seen"], 3000.0)
        transitions = [(h["from"], h["to"]) for h in rec["history"]]
        self.assertIn((lc.RESOLVED, lc.REOPENED), transitions)

    def test_duplicate_across_runs_same_fingerprint(self):
        f1 = _finding(target="http://x.example/.env?session=aaa")
        f2 = _finding(target="http://x.example/.env?session=bbb")
        self.store.reconcile_run([f1], run_id="run_1", now=1000.0)
        s = self.store.reconcile_run([f2], run_id="run_2", now=2000.0)
        self.assertEqual(s["new"], [])
        self.assertEqual(self.store.get(f1["fingerprint"])["seen_count"], 2)
        self.assertEqual(f2["seen_count"], 2)

    def test_accepted_risk_persists_while_seen(self):
        f1 = _finding()
        self.store.reconcile_run([f1], run_id="run_1", now=1000.0)
        self.store.set_state(f1["fingerprint"], lc.ACCEPTED_RISK, now=1500.0)
        f2 = _finding()
        self.store.reconcile_run([f2], run_id="run_2", now=2000.0)
        self.assertEqual(f2["verification_state"], lc.ACCEPTED_RISK)

    def test_accepted_risk_not_auto_resolved(self):
        f1 = _finding()
        self.store.reconcile_run([f1], run_id="run_1", now=1000.0)
        self.store.set_state(f1["fingerprint"], lc.ACCEPTED_RISK, now=1500.0)
        s = self.store.reconcile_run([], run_id="run_2", now=2000.0)
        self.assertEqual(s["resolved"], [])
        self.assertEqual(self.store.get(f1["fingerprint"])["verification_state"],
                         lc.ACCEPTED_RISK)

    def test_unconfirmed_upgrades_to_confirmed_on_reproduction(self):
        f1 = _finding(evidenceBundle=_bundle((200, 403)))
        self.store.reconcile_run([f1], run_id="run_1", now=1000.0)
        self.assertEqual(f1["verification_state"], lc.UNCONFIRMED)
        f2 = _finding(evidenceBundle=_bundle((200, 403)))
        self.store.reconcile_run([f2], run_id="run_2", now=2000.0)
        self.assertEqual(f2["verification_state"], lc.CONFIRMED)
        self.assertEqual(f2["confidence"], "High")

    def test_store_persists_to_disk(self):
        f1 = _finding()
        self.store.reconcile_run([f1], run_id="run_1", now=1000.0)
        reopened = lc.FindingLifecycleStore(self.path)
        self.assertIsNotNone(reopened.get(f1["fingerprint"]))

    def test_invalid_manual_state_rejected(self):
        with self.assertRaises(ValueError):
            self.store.set_state("x" * 32, "Banana")


PLANTED = {
    "bearer": "Bearer sk-live-plantedtoken123456",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.plantedSignaturePart123",
    "aws": "AKIAIOSFODNN7EXAMPLE",
    "cookie": "session=planted-cookie-value-42",
    "apikey": "planted-api-key-98765",
    "password": "planted-password-hunter2",
}


class RedactionTests(unittest.TestCase):
    def _record(self):
        return {
            "method": "POST", "url": f"http://x.example/login?api_key={PLANTED['apikey']}",
            "request_headers": {
                "Authorization": PLANTED["bearer"],
                "Cookie": PLANTED["cookie"],
                "X-Api-Key": PLANTED["apikey"],
                "X-Test": "benign-value",
                "Content-Type": "application/json"},
            "request_body": json.dumps({"password": PLANTED["password"],
                                        "note": "keep-me-visible"}),
            "status": 200,
            "response_headers": {"Set-Cookie": PLANTED["cookie"],
                                 "X-Frame-Options": "DENY"},
            "response_body": f"token={PLANTED['jwt']} aws={PLANTED['aws']} hello world",
        }

    def test_bundle_contains_no_planted_secret(self):
        bundle = ev.bundle_for_finding(_finding(), [self._record()])
        blob = json.dumps(bundle)
        for secret in PLANTED.values():
            # Bearer value without scheme, cookie value, etc.
            needle = secret.split(" ", 1)[-1].split("=", 1)[-1]
            self.assertNotIn(needle, blob)
        self.assertNotIn("sk-live-plantedtoken123456", blob)
        self.assertNotIn("planted-password-hunter2", blob)

    def test_non_secret_evidence_intact(self):
        bundle = ev.bundle_for_finding(_finding(), [self._record()])
        blob = json.dumps(bundle)
        self.assertIn("benign-value", blob)
        self.assertIn("keep-me-visible", blob)
        self.assertIn("hello world", blob)
        self.assertIn("DENY", blob)

    def test_redaction_markers_preserve_correlation(self):
        rec = ev.redact_record(self._record())
        auth = rec["request_headers"]["Authorization"]
        self.assertTrue(auth.startswith("Bearer <redacted:sha256:"))
        # Same secret in two places -> same marker.
        rec2 = ev.redact_record(self._record())
        self.assertEqual(rec["request_headers"]["X-Api-Key"],
                         rec2["request_headers"]["X-Api-Key"])

    def test_redaction_idempotent(self):
        once = ev.redact_record(self._record())
        twice = ev.redact_record(once)
        self.assertEqual(once, twice)

    def test_write_evidence_dir_redacts_legacy_bundle(self):
        f = _finding()
        # Hand-build an unredacted (legacy) bundle.
        rec = self._record()
        bundle = {"finding": ev.finding_key(f), "check": f["check"],
                  "title": f["title"], "severity": f["severity"],
                  "target": f["target"], "evidence": f["evidence"],
                  "exchanges": [rec], "curl": [ev.curl_command(rec)],
                  "reproduce": [ev.curl_command(rec)]}
        import hashlib
        bundle["sha256"] = hashlib.sha256(
            json.dumps(bundle, sort_keys=True).encode()).hexdigest()
        f["evidenceBundle"] = bundle
        with tempfile.TemporaryDirectory() as tmp:
            manifest = ev.write_evidence_dir([f], tmp)
            all_text = ""
            for name in os.listdir(tmp):
                all_text += open(os.path.join(tmp, name)).read()
            self.assertNotIn("sk-live-plantedtoken123456", all_text)
            self.assertNotIn("planted-cookie-value-42", all_text)
            self.assertNotIn("planted-password-hunter2", all_text)
            data = json.load(open(os.path.join(tmp, "manifest.json")))
            ok, errors = ev.verify_manifest(data["manifest"], data["bundles"])
            self.assertTrue(ok, errors)
            self.assertEqual(manifest["count"], 1)

    def test_config_bundle_redacts_file_secrets(self):
        f = _finding(check="config-env", target=".env")
        bundle = ev.bundle_for_config_finding(
            f, f"API_KEY={PLANTED['apikey']}\nDEBUG=true\n")
        blob = json.dumps(bundle)
        self.assertNotIn(PLANTED["apikey"], blob)
        self.assertIn("DEBUG=true", blob)


if __name__ == "__main__":
    unittest.main()
