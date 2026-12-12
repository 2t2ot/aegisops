"""Claude-loop round 1: SARIF-in verifier, proof-bundle redaction leak
test (first), read-only safety default, netpolicy private/metadata deny.
Loopback lab only."""
import json
import os
import unittest

from aegisops import evidence, idor, importers, netpolicy

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def _load(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


class ImporterParseTest(unittest.TestCase):
    def test_sarif_semgrep_shape(self):
        cands = importers.parse_sarif(_load("semgrep.sarif"))
        self.assertEqual(len(cands), 2)
        ac = [c for c in cands if c.access_control]
        self.assertEqual(len(ac), 1)
        self.assertEqual(ac[0].path, "/api/orders/:id")
        self.assertEqual(ac[0].cwe, "CWE-862")

    def test_nuclei_jsonl(self):
        cands = importers.parse_nuclei(_load("nuclei.jsonl"))
        self.assertEqual(len(cands), 2)  # malformed line skipped
        ac = [c for c in cands if c.access_control]
        self.assertEqual(len(ac), 1)
        self.assertEqual(ac[0].path, "/api/orders/:id")

    def test_zap_json(self):
        cands = importers.parse_zap(_load("zap.json"))
        self.assertEqual(len(cands), 2)
        ac = [c for c in cands if c.access_control]
        self.assertEqual(len(ac), 1)
        self.assertEqual(ac[0].path, "/api/orders/:id")

    def test_garbage_degrades(self):
        self.assertEqual(importers.parse_any(""), [])
        self.assertEqual(importers.parse_sarif("{nope"), [])
        self.assertEqual(importers.parse_zap("[1,2]"), [])


class _FakePool:
    """In-memory staging double: owner marker leaks to attacker only
    when vulnerable=True."""
    base = "http://127.0.0.1:18799"

    def __init__(self, vulnerable=True):
        self.vulnerable = vulnerable
        self.calls = []

    def request(self, acct, method, path, body=None):
        self.calls.append((acct.username, method, path))
        if acct.username == "alice":
            return 200, {}, '{"id":1,"secret":"ALICE-MARKER"}'
        if self.vulnerable:
            return 200, {}, '{"id":1,"secret":"ALICE-MARKER"}'
        return 403, {}, '{"error":"forbidden"}'


def _ctx():
    link = idor.ProjectLink(staging_url="http://127.0.0.1:18799")
    return idor.prove_ownership(link, allow_loopback_lab=True)


def _seed():
    return {"/api/orders/:id": {
        "owner": idor.Account("alice", "pw"), "attacker": idor.Account("bob", "pw"),
        "object_id": 1, "marker": "ALICE-MARKER"}}


class VerifyCandidatesTest(unittest.TestCase):
    def test_confirmed_and_metric(self):
        cands = importers.parse_any(_load("semgrep.sarif"))
        results = importers.verify_candidates(_ctx(), _FakePool(True), cands, _seed())
        states = [r["state"] for r in results]
        self.assertEqual(states, ["confirmed", "not-tested"])
        metric = importers.verification_metric(results)
        self.assertEqual(metric["confirmed"], 1)
        self.assertEqual(metric["tested"], 1)
        self.assertEqual(metric["pct_confirmed_of_tested"], 100.0)
        self.assertIn("1/1", metric["summary"])

    def test_unconfirmed_when_blocked(self):
        cands = importers.parse_any(_load("zap.json"))
        results = importers.verify_candidates(_ctx(), _FakePool(False), cands, _seed())
        self.assertEqual(results[0]["state"], "unconfirmed")
        self.assertEqual(results[0]["finding_state"], "clean")


class ReadOnlyDefaultTest(unittest.TestCase):
    def test_write_class_refused_without_sandbox(self):
        pool = _FakePool(True)
        seed = _seed()["/api/orders/:id"]
        finding = idor.confirm_idor(_ctx(), pool, "/api/orders/:id",
                                    seed["owner"], seed["attacker"], 1,
                                    "ALICE-MARKER", method="DELETE")
        self.assertEqual(finding.state, "not-tested")
        self.assertEqual(pool.calls, [])  # refused before any request

    def test_write_class_allowed_in_sandbox(self):
        pool = _FakePool(True)
        seed = _seed()["/api/orders/:id"]
        finding = idor.confirm_idor(_ctx(), pool, "/api/orders/:id",
                                    seed["owner"], seed["attacker"], 1,
                                    "ALICE-MARKER", method="DELETE",
                                    sandbox=True)
        self.assertEqual(finding.state, "confirmed")


class NetPolicyDenyTest(unittest.TestCase):
    def test_private_and_metadata_denied_by_default(self):
        for ip in ("10.0.0.5", "192.168.1.1", "172.16.0.9",
                   "169.254.169.254", "100.100.100.200", "127.0.0.1"):
            with self.subTest(ip=ip):
                with self.assertRaises(netpolicy.NetPolicyError):
                    netpolicy.check_ip(ip)

    def test_private_opt_in_never_lifts_metadata(self):
        policy = netpolicy.NetPolicy(allow_private_lab=True,
                                     allow_loopback_lab=True)
        netpolicy.check_ip("192.168.1.1", policy)  # opt-in: no raise
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.check_ip("169.254.169.254", policy)


class ProofBundleRedactionLeakTest(unittest.TestCase):
    """Claude: test redaction first. No secret may survive into the
    bundle JSON or its PR-comment markdown."""
    SECRETS = ["supersecrettoken123", "session=abc123cookievalue",
               "hunter2password", "AKIAIOSFODNN7EXAMPLE"]

    def _bundle(self):
        rec = {"method": "GET", "url": "http://127.0.0.1/api/orders/1",
               "request_headers": {"Authorization": "Bearer supersecrettoken123",
                                   "Cookie": "session=abc123cookievalue"},
               "request_body": '{"password": "hunter2password"}',
               "status": 200, "response_headers": {"Set-Cookie": "session=abc123cookievalue"},
               "response_body": "key AKIAIOSFODNN7EXAMPLE leaked"}
        return evidence.build_proof_bundle(
            "IDOR /api/orders/:id", control=rec, attack=rec, victim=rec,
            before=rec, after="attack now 403",
            diff="+ if (order.ownerId !== req.user.id) return 403; // token=supersecrettoken123")

    def test_no_secret_in_bundle_or_markdown(self):
        bundle = self._bundle()
        blob = json.dumps(bundle) + evidence.proof_bundle_markdown(bundle)
        for secret in self.SECRETS:
            self.assertNotIn(secret, blob)
        self.assertIn("<redacted:sha256:", blob)

    def test_bundle_hashed_and_roles_present(self):
        bundle = self._bundle()
        self.assertEqual(len(bundle["sha256"]), 64)
        for role in ("control", "attack", "victim", "before", "after", "diff"):
            self.assertTrue(bundle[role])


if __name__ == "__main__":
    unittest.main()
