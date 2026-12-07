"""AegisOps v11 mapping tests: new probe classes carry OWASP/CWE,
compliance (CIS/SOC2/ATT&CK/ISO), and attack-path chaining rules."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import attackpath, compliance, owasp

V11_CHECKS = ("sqli", "xxe", "dom-xss", "prototype-pollution",
              "subdomain-takeover", "discovered-reflection",
              "discovered-ssti", "discovered-open-redirect")


class V11MappingTests(unittest.TestCase):
    def test_owasp_covers_v11_checks(self):
        for check in V11_CHECKS:
            self.assertIn(check, owasp.MAPPING)
            cat, cwe, _name = owasp.MAPPING[check]
            self.assertTrue(cat.startswith("A0"), check)
            self.assertTrue(cwe.startswith("CWE-"), check)

    def test_sqli_cwe_89(self):
        self.assertEqual(owasp.MAPPING["sqli"][1], "CWE-89")

    def test_xxe_cwe_611(self):
        self.assertEqual(owasp.MAPPING["xxe"][1], "CWE-611")

    def test_compliance_covers_v11_checks(self):
        for check in V11_CHECKS:
            self.assertIn(check, compliance.MAPPING)
            self.assertIn(check, compliance.ISO_MAPPING)

    def test_compliance_annotate_v11(self):
        findings = [{"check": "sqli", "title": "x"}, {"check": "xxe", "title": "y"}]
        compliance.annotate_compliance(findings)
        for f in findings:
            self.assertIn("attack", f)
            self.assertIn("cis", f)

    def test_attackpath_chains_v11(self):
        for check in V11_CHECKS:
            self.assertIn(check, attackpath.CHAIN_RULES)
            self.assertIn(check, attackpath.STEP_LABELS)

    def test_sqli_path_reaches_pii(self):
        findings = [{"check": "sqli", "severity": "critical",
                     "title": "SQL injection", "target": "http://x/lookup"}]
        paths = attackpath.build_paths(findings)
        self.assertTrue(any(p["impact"] == "pii" for p in paths))

    def test_xxe_path_reaches_internal(self):
        findings = [{"check": "xxe", "severity": "critical",
                     "title": "XXE", "target": "http://x/parse"}]
        paths = attackpath.build_paths(findings)
        self.assertTrue(any(p["impact"] == "internal-access" for p in paths))

    def test_dom_xss_chains_with_cookies_to_session(self):
        findings = [
            {"check": "dom-xss", "severity": "medium", "title": "DOM XSS",
             "target": "http://x/app.js"},
            {"check": "cookies", "severity": "medium", "title": "weak cookie",
             "target": "http://x/"},
        ]
        paths = attackpath.build_paths(findings)
        self.assertTrue(any(p["impact"] == "session" for p in paths), paths)

    def test_mapping_sets_stay_in_sync(self):
        self.assertEqual(set(compliance.MAPPING), set(owasp.MAPPING))
        self.assertEqual(set(compliance.ISO_MAPPING), set(owasp.MAPPING))


if __name__ == "__main__":
    unittest.main()
