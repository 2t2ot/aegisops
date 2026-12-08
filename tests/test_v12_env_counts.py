"""v12 environment-labeled counts tests (Dec 8 lever A).

The demo estate reports 67 findings with OSV dependency data and 63
without it (5 lodash/express advisories collapse into 1 'OSV lookup
unavailable' notice). Every surface — JSON result, Markdown report,
HTML report — must render the same labeled arithmetic so demo and
README can never appear to disagree.
"""
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops.report import environment_summary, render_html, render_markdown


def _finding(check, title, severity="high", source="runtime"):
    return {"check": check, "title": title, "severity": severity,
            "target": "http://127.0.0.1:8765", "evidence": "e",
            "why": "w", "fix": "f", "source": source, "priority": 10}


def _demo_estate_findings(osv=True):
    """62 runtime/config findings + 5 dependency advisories (or the
    single OSV-unavailable notice) = the 67/63 pair."""
    findings = [_finding("security-headers", f"Header issue {i}")
                for i in range(62)]
    if osv:
        findings += [
            _finding("dependencies", "lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm"),
            _finding("dependencies", "lodash 4.17.20 affected by GHSA-29mw-wpgm-hmr9"),
            _finding("dependencies", "lodash 4.17.20 affected by GHSA-r5fr-rjxr-66jc"),
            _finding("dependencies", "express 4.17.1 affected by GHSA-rv95-896h-c2vc"),
            _finding("dependencies", "express 4.17.1 affected by GHSA-qw6h-vgh9-j6wx"),
        ]
    else:
        findings.append(_finding("dependencies", "OSV lookup unavailable", "info"))
    return findings


class TestEnvironmentSummary(unittest.TestCase):
    def test_with_osv_67_and_without_63(self):
        env = environment_summary({"findings": _demo_estate_findings(osv=True)})
        self.assertEqual(env["total"], 67)
        self.assertEqual(env["osvFindings"], 5)
        self.assertEqual(env["withoutOsvTotal"], 63)
        self.assertTrue(env["osvAvailable"])

    def test_label_states_both_numbers(self):
        env = environment_summary({"findings": _demo_estate_findings(osv=True)})
        self.assertIn("67 findings with OSV dependency data", env["label"])
        self.assertIn("reports 63", env["label"])
        self.assertIn("62 runtime/config + 5 dependency advisories", env["label"])

    def test_osv_unavailable_run_labels_itself(self):
        env = environment_summary({"findings": _demo_estate_findings(osv=False)})
        self.assertEqual(env["total"], 63)
        self.assertFalse(env["osvAvailable"])
        self.assertIn("OSV dependency data unavailable", env["label"])

    def test_no_dependencies_no_osv_claim(self):
        env = environment_summary({"findings": [_finding("cors", "CORS issue")]})
        self.assertEqual(env["total"], 1)
        self.assertEqual(env["withoutOsvTotal"], 1)
        self.assertIn("no dependency advisories", env["label"])

    def test_by_source_breakdown(self):
        findings = [_finding("cors", "a"), _finding("config-dockerfile", "b", source="config"),
                    _finding("dependencies", "lodash 4.17.20 affected by GHSA-35jh-r3h4-6jhm")]
        env = environment_summary({"findings": findings})
        self.assertEqual(env["bySource"], {"runtime": 2, "config": 1})


class TestRenderedLabels(unittest.TestCase):
    def _result(self, osv=True):
        return {"score": 13, "findings": _demo_estate_findings(osv=osv),
                "actions": [], "trace": [], "attackPaths": [], "risk": {}}

    def test_markdown_renders_labeled_counts(self):
        md = render_markdown(self._result())
        self.assertIn("Findings (environment-labeled):", md)
        self.assertIn("67 findings with OSV dependency data", md)
        self.assertIn("reports 63", md)

    def test_html_renders_labeled_counts(self):
        html_doc = render_html(self._result())
        self.assertIn("environment-labeled", html_doc)
        self.assertIn("67 findings with OSV dependency data", html_doc)

    def test_markdown_and_html_agree(self):
        import html as html_mod
        result = self._result()
        label = environment_summary(result)["label"]
        self.assertIn(label, render_markdown(result))
        self.assertIn(html_mod.escape(label), render_html(result))

    def test_result_environment_field_is_used_when_present(self):
        result = self._result()
        result["environment"] = environment_summary(result)
        self.assertIn(result["environment"]["label"], render_markdown(result))


if __name__ == "__main__":
    unittest.main()
