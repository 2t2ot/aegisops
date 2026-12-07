"""AegisOps v10 tests: attack-path graph, risk-in-money math, OWASP and
compliance/KEV mapping.

The graph tests pin causal chaining (a step must require what an earlier
step grants), blast-radius arithmetic, and the what-if broken-paths diff.
Risk tests pin the banding, range arithmetic, estate cap, and the
ESTIMATE labeling contract.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import compliance, owasp
from aegisops.attackpath import (
    CHAIN_RULES, broken_paths, build_paths, render_paths_markdown,
    render_paths_svg,
)
from aegisops.risk import (
    IBM_GLOBAL_AVERAGE_USD, estate_risk, expected_loss_range,
    likelihood_band, render_risk_markdown,
)


def _param(cls, cases, make):
    for name, case in cases:
        setattr(cls, f"test_{name}", make(case))
    return cls


def F(check, severity="high", title=None, target="http://x.example/", **kw):
    f = {"check": check, "severity": severity, "title": title or f"{check} finding",
         "target": target, "evidence": "ev", "why": "why", "fix": "fix"}
    f.update(kw)
    return f


def only_path(findings):
    paths = build_paths(findings)
    assert len(paths) == 1, paths
    return paths[0]


# ---------------------------------------------------------------------------
# Single-step paths: impact + blast per capability rule
# ---------------------------------------------------------------------------

SINGLE_CASES = [
    # (finding kwargs, impact, blast, entry)
    ("exposed_credentials", F("exposed-files", "critical"), "credentials", 80, "unauthenticated"),
    ("traversal_credentials", F("path-traversal"), "credentials", 80, "unauthenticated"),
    ("ssrf_internal", F("ssrf", "critical"), "internal-access", 75, "unauthenticated"),
    ("idor_pii", F("idor-bac", "critical"), "pii", 90, "unauthenticated"),
    ("jwt_admin", F("jwt-none", "critical"), "admin-access", 95, "unauthenticated"),
    ("mass_admin", F("mass-assignment"), "admin-access", 95, "unauthenticated"),
    ("sibling_admin", F("sibling-sweep", title="Incomplete-fix sibling: /admin/ bypasses /admin guard"),
     "admin-access", 95, "unauthenticated"),
    ("sibling_redirect_ato", F("sibling-sweep", "medium",
                               title="Redirect guard sibling: protocol-relative // URL bypasses prefix check"),
     "account-takeover", 85, "unauthenticated"),
    ("template_code_exec", F("template-injection"), "code-execution", 100, "unauthenticated"),
    ("object_code_exec", F("object-injection"), "code-execution", 100, "unauthenticated"),
    ("reflection_session_victim", F("reflection", "medium"), "session-script", 28, "victim-interaction"),
    ("cache_key_session", F("cache-key"), "session", 60, "unauthenticated"),
    ("reset_ato_victim", F("reset-poisoning"), "account-takeover", 42, "victim-interaction"),
    ("redirect_ato_victim", F("open-redirect", "medium"), "account-takeover", 42, "victim-interaction"),
    ("cors_credentialed_pii_victim", F("cors", title="CORS reflects arbitrary Origin with credentials"),
     "pii", 45, "victim-interaction"),
    ("cors_wildcard_recon", F("cors", "medium", title="CORS allows any origin (*)"),
     "recon", 10, "victim-interaction"),
    ("state_manipulation", F("state-machine"), "data-manipulation", 70, "unauthenticated"),
    ("race_manipulation", F("race"), "data-manipulation", 70, "unauthenticated"),
    ("auth_session", F("auth-session"), "session", 60, "unauthenticated"),
    ("lockout_ato", F("auth-lockout", "medium"), "account-takeover", 85, "unauthenticated"),
    ("graphql_api_map", F("graphql-introspection", "medium"), "api-map", 30, "unauthenticated"),
    ("openapi_api_map", F("openapi-exposure", "medium"), "api-map", 30, "unauthenticated"),
    ("sourcemap_source", F("sourcemap-exposure", "medium"), "source-code", 45, "unauthenticated"),
    ("deps_critical_code_exec", F("dependencies", "critical"), "code-execution", 100, "unauthenticated"),
    ("deps_high_known_vuln", F("dependencies", "high"), "known-vuln", 60, "unauthenticated"),
    ("deps_low_known_vuln", F("dependencies", "low"), "known-vuln", 60, "unauthenticated"),
    ("info_leak_recon", F("info-leak", "low"), "recon", 20, "unauthenticated"),
    ("robots_recon", F("robots-disclosure", "low"), "recon", 20, "unauthenticated"),
    ("error_recon", F("error-disclosure", "medium"), "recon", 20, "unauthenticated"),
    ("directory_source", F("directory-listing", "medium"), "source-code", 45, "unauthenticated"),
    ("monitoring_recon", F("monitoring", "low"), "recon", 20, "unauthenticated"),
    ("tls_session", F("tls", "medium"), "session", 60, "unauthenticated"),
    ("methods_manipulation", F("http-methods", "low"), "data-manipulation", 70, "unauthenticated"),
    ("headers_recon", F("security-headers", "low"), "recon", 20, "unauthenticated"),
    ("cache_session", F("cache", "medium"), "session", 60, "unauthenticated"),
    ("security_txt_recon", F("security-txt", "low"), "recon", 20, "unauthenticated"),
    ("honeytoken_credentials", F("honeytoken", "critical"), "credentials", 80, "unauthenticated"),
    ("dockerfile_secrets_credentials",
     F("config-dockerfile", "critical", title="Dockerfile copies secrets into the image"),
     "credentials", 80, "unauthenticated"),
    ("dockerfile_curlsh_code_exec",
     F("config-dockerfile", title="Dockerfile pipes remote script into a shell"),
     "code-execution", 100, "unauthenticated"),
    ("dockerfile_root_priv_esc",
     F("config-dockerfile", title="Dockerfile runs as root (no non-root USER)"),
     "privilege-escalation", 70, "unauthenticated"),
    ("dockerfile_unpinned_known_vuln",
     F("config-dockerfile", "medium", title="Dockerfile base image unpinned: python:latest"),
     "known-vuln", 60, "unauthenticated"),
    ("config_exposed_is_potential_recon",
     F("exposed-files", "high", title="Server config does not block sensitive paths",
       source="config"),
     "recon", 20, "unauthenticated"),
    ("authz_any_account_pii", F("authz-boundary"), "pii", 63, "any-account"),
]


class SinglePathTests(unittest.TestCase):
    def test_empty_findings_no_paths(self):
        self.assertEqual(build_paths([]), [])

    def test_unknown_check_ignored(self):
        self.assertEqual(build_paths([F("mystery-check")]), [])

    def test_narrative_ends_with_impact(self):
        path = only_path([F("jwt-none", "critical", title="JWT alg=none accepted")])
        self.assertEqual(path["narrative"], "JWT alg=none accepted → ADMIN ACCESS")
        self.assertEqual(path["capabilities"], ["admin-access"])
        self.assertEqual(path["checks"], ["jwt-none"])

    def test_every_chain_rule_check_is_mapped(self):
        # Every runtime/config check the agent emits has a chaining rule.
        for check in ("security-headers", "exposed-files", "ssrf", "idor-bac",
                      "authz-boundary", "config-dockerfile", "honeytoken"):
            self.assertIn(check, CHAIN_RULES)


def _single_make(case):
    _name, finding, impact, blast, entry = case

    def test(self):
        path = only_path([finding])
        self.assertEqual(path["impact"], impact)
        self.assertEqual(path["blast_radius"], blast)
        self.assertEqual(path["entry"], entry)
        self.assertEqual(len(path["steps"]), 1)

    return test


_param(SinglePathTests, [(c[0], c) for c in SINGLE_CASES], _single_make)


# ---------------------------------------------------------------------------
# Causal chaining
# ---------------------------------------------------------------------------

class ChainingTests(unittest.TestCase):
    def paths_with_checks(self, findings, checks):
        return [p for p in build_paths(findings) if p["checks"] == checks]

    def test_credentials_unlock_authz_chain(self):
        findings = [F("exposed-files", "critical"), F("authz-boundary")]
        chains = self.paths_with_checks(findings, ["exposed-files", "authz-boundary"])
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain["impact"], "pii")
        # 90 * 1.0 (unauthenticated entry) * 0.85 (2 steps) = 76.5 -> 76
        self.assertEqual(chain["blast_radius"], 76)
        self.assertEqual(chain["entry"], "unauthenticated")
        self.assertEqual(chain["capabilities"], ["credentials", "pii"])

    def test_bug_internal_access_chain_needs_transitive_implication(self):
        # BUG: IMPLIES encodes internal-access -> credentials and
        # credentials -> session, but build_paths' satisfied() checks only
        # ONE implication hop (and the unlockers set is built in a single
        # pass), so SSRF can never chain into the session-requiring
        # authz-boundary step. Correct: implication is transitive —
        # holding internal access satisfies a session requirement via
        # credentials, producing the ssrf -> authz-boundary breach path.
        findings = [F("ssrf", "critical"), F("authz-boundary")]
        chains = self.paths_with_checks(findings, ["ssrf", "authz-boundary"])
        self.assertEqual(len(chains), 1)

    def test_bug_source_code_chain_needs_transitive_implication(self):
        # BUG: same non-transitive implication as above — source-code ->
        # credentials -> session should unlock authz-boundary, but the
        # one-hop check drops the chain. Correct: the chain exists.
        findings = [F("sourcemap-exposure", "medium"), F("authz-boundary")]
        chains = self.paths_with_checks(findings, ["sourcemap-exposure", "authz-boundary"])
        self.assertEqual(len(chains), 1)

    def test_bug_cookies_rule_is_dead(self):
        # BUG: the cookies chaining rule can never fire. It requires
        # session-script (satisfiable only by already holding session)
        # and grants session — but the DFS prunes any step whose grant is
        # already held, so after reflection grants session the cookies
        # step is skipped, and alone its requirement is unmet. The
        # classic XSS -> cookie-theft -> session chain is unrepresentable.
        # Correct: reflection -> cookies forms a 2-step path to session.
        findings = [F("reflection", "medium"), F("cookies", "medium")]
        chains = self.paths_with_checks(findings, ["reflection", "cookies"])
        self.assertEqual(len(chains), 1)
        # session impact 60 * 0.5 victim * 0.85 = 25.5 -> 26
        self.assertEqual(chains[0]["blast_radius"], 26)

    def test_cookies_alone_cannot_start_chain(self):
        # cookies requires session-script; with no session-granting
        # finding present there is no complete path.
        self.assertEqual(build_paths([F("cookies", "medium")]), [])

    def test_two_unconditional_findings_do_not_chain(self):
        # Later steps must REQUIRE something: two directly-reachable
        # findings are parallel paths, not a causal chain.
        findings = [F("exposed-files", "critical"), F("jwt-none", "critical")]
        paths = build_paths(findings)
        self.assertTrue(all(len(p["steps"]) == 1 for p in paths))
        self.assertEqual({p["impact"] for p in paths}, {"credentials", "admin-access"})

    def test_chains_bounded_and_transitive_in_full_estate(self):
        # With transitive implication, 3-step causal chains exist
        # (e.g. reflection -> cookies -> authz-boundary); DFS caps at 4.
        findings = [F(check, "high") for check in CHAIN_RULES]
        paths = build_paths(findings, max_paths=200)
        self.assertTrue(paths)
        self.assertLessEqual(max(len(p["steps"]) for p in paths), 4)
        self.assertTrue(any(len(p["steps"]) == 3 for p in paths))

    def test_paths_sorted_by_blast_desc(self):
        findings = [F("info-leak", "low"), F("template-injection"), F("idor-bac", "critical")]
        blasts = [p["blast_radius"] for p in build_paths(findings)]
        self.assertEqual(blasts, sorted(blasts, reverse=True))
        self.assertEqual(blasts[0], 100)

    def test_max_paths_respected(self):
        findings = [F(check, "high") for check in CHAIN_RULES]
        self.assertEqual(len(build_paths(findings, max_paths=3)), 3)

    def test_duplicate_findings_deduped(self):
        findings = [F("jwt-none", "critical"), F("jwt-none", "critical")]
        self.assertEqual(len(build_paths(findings)), 1)

    def test_same_check_different_targets_both_paths(self):
        findings = [F("jwt-none", "critical", target="http://a.example/"),
                    F("jwt-none", "critical", target="http://b.example/")]
        self.assertEqual(len(build_paths(findings)), 2)


class BrokenPathsTests(unittest.TestCase):
    def setUp(self):
        self.findings = [F("exposed-files", "critical"), F("authz-boundary"),
                         F("jwt-none", "critical")]
        self.paths = build_paths(self.findings)
        self.key = {f["check"]: f"{f['check']}|{f['title']}|{f['target']}"
                    for f in self.findings}

    def test_no_fixes_all_survive(self):
        result = broken_paths(self.paths, [])
        self.assertEqual(result["broken"], [])
        self.assertEqual(len(result["surviving"]), len(self.paths))

    def test_fixing_chain_head_breaks_chain(self):
        result = broken_paths(self.paths, [self.key["exposed-files"]])
        broken_checks = {tuple(p["checks"]) for p in result["broken"]}
        self.assertIn(("exposed-files", "authz-boundary"), broken_checks)
        self.assertIn(("exposed-files",), broken_checks)
        surviving_checks = {tuple(p["checks"]) for p in result["surviving"]}
        self.assertIn(("jwt-none",), surviving_checks)

    def test_fixing_chain_tail_breaks_only_chain(self):
        result = broken_paths(self.paths, [self.key["authz-boundary"]])
        broken_checks = {tuple(p["checks"]) for p in result["broken"]}
        self.assertIn(("exposed-files", "authz-boundary"), broken_checks)
        self.assertIn(("authz-boundary",), broken_checks)
        surviving_checks = {tuple(p["checks"]) for p in result["surviving"]}
        self.assertIn(("exposed-files",), surviving_checks)

    def test_fixing_everything_breaks_all(self):
        result = broken_paths(self.paths, list(self.key.values()))
        self.assertEqual(result["surviving"], [])
        self.assertEqual(len(result["broken"]), len(self.paths))

    def test_unknown_fixed_key_breaks_nothing(self):
        result = broken_paths(self.paths, ["nope|nope|nope"])
        self.assertEqual(result["broken"], [])


class PathRenderTests(unittest.TestCase):
    def test_svg_structure(self):
        findings = [F("jwt-none", "critical")]
        svg = render_paths_svg(build_paths(findings), findings)
        self.assertIn('<svg xmlns="http://www.w3.org/2000/svg"', svg)
        self.assertIn("INTERNET (unauthenticated)", svg)
        self.assertIn("jwt-none", svg)
        self.assertIn("ADMIN ACCESS · 95", svg)
        self.assertTrue(svg.endswith("</svg>"))

    def test_svg_caps_at_eight_paths(self):
        findings = [F(check, "high", target=f"http://x.example/{check}")
                    for check in list(CHAIN_RULES)[:12]]
        svg = render_paths_svg(build_paths(findings), findings)
        self.assertEqual(svg.count(">internet</text>"), 8)

    def test_svg_empty_paths_still_renders(self):
        svg = render_paths_svg([], [])
        self.assertIn("INTERNET", svg)
        self.assertIn('height="120"', svg)

    def test_svg_escapes_labels(self):
        findings = [F("jwt-none", "critical", title="<b>x</b>")]
        paths = build_paths(findings)
        svg = render_paths_svg(paths, findings)
        self.assertNotIn("<b>x</b>", svg)

    def test_markdown_empty(self):
        self.assertIn("No complete attack paths", render_paths_markdown([]))

    def test_markdown_numbered_with_blast(self):
        paths = build_paths([F("template-injection"), F("info-leak", "low")])
        md = render_paths_markdown(paths)
        self.assertIn("1. **Blast radius 100** · entry: unauthenticated · impact: code-execution", md)
        self.assertIn("Blast radius = impact weight", md)

    def test_markdown_caps_at_ten(self):
        findings = [F(check, "high", target=f"http://x.example/{check}")
                    for check in CHAIN_RULES]
        md = render_paths_markdown(build_paths(findings, max_paths=24))
        self.assertIn("10. **Blast radius", md)
        self.assertNotIn("11. **Blast radius", md)


# ---------------------------------------------------------------------------
# Risk math
# ---------------------------------------------------------------------------

BAND_CASES = [
    ("unauth_mid", {"entry": "unauthenticated", "blast_radius": 50}, (0.20, 0.60)),
    ("unauth_severe_nudges_low_up", {"entry": "unauthenticated", "blast_radius": 80}, (0.36, 0.60)),
    ("unauth_max", {"entry": "unauthenticated", "blast_radius": 100}, (0.36, 0.60)),
    ("unauth_weak_caps_high", {"entry": "unauthenticated", "blast_radius": 30}, (0.20, 0.44)),
    ("unauth_31_full_band", {"entry": "unauthenticated", "blast_radius": 31}, (0.20, 0.60)),
    ("unauth_79_full_band", {"entry": "unauthenticated", "blast_radius": 79}, (0.20, 0.60)),
    ("any_account_mid", {"entry": "any-account", "blast_radius": 50}, (0.10, 0.35)),
    ("any_account_severe", {"entry": "any-account", "blast_radius": 90}, (0.20, 0.35)),
    ("victim_mid", {"entry": "victim-interaction", "blast_radius": 50}, (0.05, 0.25)),
    ("victim_weak", {"entry": "victim-interaction", "blast_radius": 10}, (0.05, 0.17)),
    ("unknown_entry_default", {"entry": "insider", "blast_radius": 50}, (0.05, 0.3)),
    ("missing_fields_default", {}, (0.20, 0.60)),
]


class LikelihoodBandTests(unittest.TestCase):
    pass


def _band_make(case):
    _name, path, expected = case

    def test(self):
        self.assertEqual(likelihood_band(path), expected)

    return test


_param(LikelihoodBandTests, [(c[0], c) for c in BAND_CASES], _band_make)


class ExpectedLossTests(unittest.TestCase):
    PATH = {"entry": "unauthenticated", "blast_radius": 50}

    def test_range_arithmetic(self):
        r = expected_loss_range(self.PATH, 100, 10000)
        self.assertEqual(r["low_usd"], round(100 * 169 * 0.20))
        self.assertEqual(r["high_usd"], round(10000 * 169 * 0.60))
        self.assertEqual(r["records"], [100, 10000])
        self.assertEqual(r["per_record_usd"], 169)
        self.assertEqual(r["likelihood"], [0.20, 0.60])

    def test_estimate_label_and_basis(self):
        r = expected_loss_range(self.PATH, 100, 10000)
        self.assertIn("ESTIMATE", r["label"])
        self.assertEqual(r["basis"], "IBM Cost of a Data Breach Report 2024")

    def test_zero_records_low(self):
        self.assertEqual(expected_loss_range(self.PATH, 0, 100)["low_usd"], 0)

    def test_equal_bounds(self):
        r = expected_loss_range(self.PATH, 500, 500)
        self.assertEqual(r["low_usd"], round(500 * 169 * 0.2))
        self.assertEqual(r["high_usd"], round(500 * 169 * 0.6))

    def test_per_record_override(self):
        r = expected_loss_range(self.PATH, 100, 100, per_record=10)
        self.assertEqual(r["high_usd"], 600)
        self.assertEqual(r["per_record_usd"], 10)

    def test_inverted_range_rejected(self):
        with self.assertRaises(ValueError):
            expected_loss_range(self.PATH, 1000, 100)

    def test_negative_records_rejected(self):
        with self.assertRaises(ValueError):
            expected_loss_range(self.PATH, -1, 100)


class EstateRiskTests(unittest.TestCase):
    def path(self, impact="pii", entry="unauthenticated", blast=90, checks=("idor-bac",)):
        return {"impact": impact, "entry": entry, "blast_radius": blast,
                "checks": list(checks), "steps": [], "narrative": ""}

    def test_no_paths(self):
        self.assertEqual(estate_risk([], 100, 10000), {"paths": [], "estate": None})

    def test_single_path_estate_equals_path(self):
        risk = estate_risk([self.path()], 100, 10000)
        row = risk["paths"][0]
        self.assertEqual(risk["estate"]["low_usd"], row["low_usd"])
        self.assertEqual(risk["estate"]["high_usd"], row["high_usd"])
        self.assertEqual(row["impact"], "pii")
        self.assertEqual(row["checks"], ["idor-bac"])

    def test_estate_ceiling_capped_at_ibm_average(self):
        risk = estate_risk([self.path()], 1_000_000, 10_000_000)
        self.assertEqual(risk["estate"]["high_usd"], IBM_GLOBAL_AVERAGE_USD)
        self.assertGreater(risk["paths"][0]["high_usd"], IBM_GLOBAL_AVERAGE_USD)

    def test_estate_floor_is_worst_paths_low(self):
        strong = self.path(entry="unauthenticated", blast=100)
        weak = self.path(entry="victim-interaction", blast=10, impact="recon")
        risk = estate_risk([weak, strong], 100, 10000)
        worst = max(risk["paths"], key=lambda r: r["high_usd"])
        self.assertEqual(risk["estate"]["low_usd"], worst["low_usd"])
        self.assertEqual(worst["entry"], "unauthenticated")

    def test_estate_ceiling_is_capped_sum(self):
        risk = estate_risk([self.path(), self.path(impact="credentials")], 100, 1000)
        total = sum(r["high_usd"] for r in risk["paths"])
        self.assertEqual(risk["estate"]["high_usd"], min(total, IBM_GLOBAL_AVERAGE_USD))

    def test_methodology_is_transparent(self):
        risk = estate_risk([self.path()], 100, 10000)
        self.assertIn("$169/record", risk["methodology"])
        self.assertIn("IBM Cost of a Data Breach Report 2024", risk["methodology"])
        self.assertIn("never point claims", risk["methodology"])
        self.assertIn("ESTIMATE", risk["estate"]["note"])

    def test_render_empty(self):
        self.assertIn("No attack paths to price", render_risk_markdown({"paths": []}))
        self.assertIn("No attack paths to price", render_risk_markdown(None))

    def test_render_table_and_estate_line(self):
        risk = estate_risk([self.path()], 100, 10000)
        md = render_risk_markdown(risk)
        self.assertIn("## Risk in money — expected-loss ranges (ESTIMATE)", md)
        self.assertIn("| pii | 90 | 100–10,000 |", md)
        self.assertIn("**Estate planning range: $", md)


# ---------------------------------------------------------------------------
# OWASP mapping + coverage
# ---------------------------------------------------------------------------

OWASP_CASES = [
    ("ssrf", "A10:2021 Server-Side Request Forgery", "CWE-918"),
    ("jwt-none", "A07:2021 Identification and Authentication Failures", "CWE-347"),
    ("tls", "A02:2021 Cryptographic Failures", "CWE-319"),
    ("monitoring", "A09:2021 Security Logging and Monitoring Failures", "CWE-778"),
    ("dependencies", "A06:2021 Vulnerable and Outdated Components", "CWE-1104"),
    ("idor-bac", "A01:2021 Broken Access Control", "CWE-862"),
    ("reflection", "A03:2021 Injection", "CWE-79"),
    ("object-injection", "A08:2021 Software and Data Integrity Failures", "CWE-502"),
    ("race", "A04:2021 Insecure Design", "CWE-362"),
    ("security-headers", "A05:2021 Security Misconfiguration", "CWE-693"),
]


class OwaspAnnotateTests(unittest.TestCase):
    def test_unknown_check_defaults(self):
        f = F("mystery")
        owasp.annotate([f])
        self.assertEqual(f["owasp"], "A05:2021 Security Misconfiguration")
        self.assertEqual(f["cwe"], "CWE-693 Protection Mechanism Failure")

    def test_plugin_mapping_preserved(self):
        f = F("server-banner", owasp="A05:2021 Security Misconfiguration",
              cwe="CWE-200 Exposure of Sensitive Information")
        owasp.annotate([f])
        self.assertEqual(f["cwe"], "CWE-200 Exposure of Sensitive Information")

    def test_builtin_mapping_overrides_preset(self):
        f = F("ssrf", owasp="WRONG", cwe="WRONG")
        owasp.annotate([f])
        self.assertTrue(f["owasp"].startswith("A10:2021"))

    def test_annotate_returns_same_list(self):
        findings = [F("ssrf")]
        self.assertIs(owasp.annotate(findings), findings)

    def test_mapping_covers_all_ten_categories(self):
        cats = {cat.split(" ")[0] for cat, _cwe, _n in owasp.MAPPING.values()}
        self.assertEqual(cats, {f"A{ i:02d}:2021" for i in range(1, 11)})


def _owasp_make(case):
    check, cat, cwe = case

    def test(self):
        f = F(check)
        owasp.annotate([f])
        self.assertEqual(f["owasp"], cat)
        self.assertTrue(f["cwe"].startswith(cwe + " "))

    return test


_param(OwaspAnnotateTests, [(c[0].replace("-", "_"), c) for c in OWASP_CASES], _owasp_make)


class OwaspCoverageTests(unittest.TestCase):
    def test_probes_sum_to_mapping_size(self):
        rows = owasp.coverage_table([])
        self.assertEqual(sum(r["probes"] for r in rows), len(owasp.MAPPING))
        self.assertTrue(all(r["findings"] == 0 for r in rows))

    def test_categories_sorted(self):
        rows = owasp.coverage_table([])
        cats = [r["category"] for r in rows]
        self.assertEqual(cats, sorted(cats))

    def test_findings_counted_per_category(self):
        findings = [F("ssrf"), F("ssrf", title="other"), F("jwt-none")]
        owasp.annotate(findings)
        rows = {r["category"]: r for r in owasp.coverage_table(findings)}
        self.assertEqual(rows["A10:2021 Server-Side Request Forgery"]["findings"], 2)
        self.assertEqual(rows["A07:2021 Identification and Authentication Failures"]["findings"], 1)
        self.assertEqual(rows["A10:2021 Server-Side Request Forgery"]["cwes"], ["CWE-918"])

    def test_render_totals_and_label(self):
        findings = [F("ssrf")]
        owasp.annotate(findings)
        md = owasp.render_coverage_markdown(findings, run_label="v10 run")
        self.assertIn("| OWASP Top 10 (2021) | Probes | Findings (v10 run) | CWE |", md)
        self.assertIn(f"| **Total** | **{len(owasp.MAPPING)}** | **1** | |", md)
        self.assertIn("produced findings in 1 of them", md)


# ---------------------------------------------------------------------------
# Compliance + KEV grounding
# ---------------------------------------------------------------------------

class KevTests(unittest.TestCase):
    def test_exact_cve_match(self):
        status = compliance.kev_status(
            F("dependencies", title="log4j 2.14 affected by CVE-2021-44228"))
        self.assertEqual(status["kev"], "cve")
        self.assertEqual(status["exemplars"], ["CVE-2021-44228"])
        self.assertIn("CISA KEV", status["note"])
        self.assertIn(compliance.KEV_CAPTURED, status["note"])

    def test_exact_cve_beats_class(self):
        status = compliance.kev_status(
            F("ssrf", title="thing affected by CVE-2021-26855"))
        self.assertEqual(status["kev"], "cve")

    def test_class_match_ssrf(self):
        status = compliance.kev_status(F("ssrf", title="SSRF: internal read"))
        self.assertEqual(status["kev"], "class")
        self.assertEqual(status["exemplars"], ["CVE-2021-26855"])
        self.assertIn("Actively exploited weakness class", status["note"])
        self.assertIn("ProxyLogon", status["note"])

    def test_class_match_two_exemplars(self):
        status = compliance.kev_status(F("path-traversal"))
        self.assertEqual(status["exemplars"], ["CVE-2019-19781", "CVE-2020-1938"])

    def test_no_match(self):
        status = compliance.kev_status(F("security-txt", "low"))
        self.assertEqual(status["kev"], None)
        self.assertEqual(status["exemplars"], [])
        self.assertIn("No KEV match", status["note"])

    def test_cve_in_evidence_only_is_not_exact(self):
        f = F("dependencies", title="lodash affected by GHSA-x", evidence="see CVE-2021-44228")
        self.assertEqual(compliance.kev_status(f)["kev"], "class")

    def test_exemplar_cves_all_in_catalog_subset(self):
        for exemplars in compliance.KEV_CLASS_EXEMPLARS.values():
            for cve, _name in exemplars:
                self.assertIn(cve, compliance.KEV_CVES)


class ComplianceAnnotateTests(unittest.TestCase):
    def test_mapping_attached(self):
        f = F("idor-bac", "critical")
        compliance.annotate_compliance([f])
        self.assertEqual(f["cis"], ["CIS 6.1"])
        self.assertEqual(f["soc2"], ["CC6.1"])
        self.assertEqual(f["attack"], "T1190 Exploit Public-Facing Application")
        self.assertEqual(f["kev"]["kev"], "class")

    def test_security_txt_has_no_attack_technique(self):
        f = F("security-txt", "low")
        compliance.annotate_compliance([f])
        self.assertIn("defensive process", f["attack"])
        self.assertEqual(f["cis"], ["CIS 17.1"])

    def test_unknown_check_gets_empty_controls(self):
        f = F("mystery")
        compliance.annotate_compliance([f])
        self.assertEqual(f["cis"], [])
        self.assertEqual(f["soc2"], [])
        self.assertIn("defensive process", f["attack"])

    def test_compliance_mapping_covers_owasp_checks(self):
        self.assertEqual(set(compliance.MAPPING), set(owasp.MAPPING))

    def test_every_attack_technique_wellformed(self):
        for check, m in compliance.MAPPING.items():
            if m["attack"] is not None:
                self.assertRegex(m["attack"][0], r"^T\d{4}(\.\d{3})?$", check)

    def test_render_table_and_kev_summary(self):
        findings = [F("ssrf"), F("ssrf", title="second"),
                    F("dependencies", title="x affected by CVE-2021-44228")]
        compliance.annotate_compliance(findings)
        md = compliance.render_compliance_markdown(findings)
        self.assertIn("supports evidence for", md)
        self.assertIn("| ssrf | 2 | 13.4, 16.1 | CC6.6, CC6.1 |", md)
        self.assertIn("class: CVE-2021-26855", md)
        self.assertIn("KEV grounding this run: 1 exact-CVE matches, "
                      "2 findings in actively exploited weakness classes.", md)
        self.assertIn(compliance.KEV_CAPTURED, md)

    def test_render_empty_findings(self):
        md = compliance.render_compliance_markdown([])
        self.assertIn("0 exact-CVE matches, 0 findings", md)


if __name__ == "__main__":
    unittest.main()
