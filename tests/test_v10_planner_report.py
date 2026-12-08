"""AegisOps v10 tests: planner math, artifacts, report renderers, SARIF.

Synthetic finding sets pin the deterministic core: posture-score caps,
priority = severity weight + exposure bonus + recurrence, config/runtime
merge, artifact generation, Markdown/HTML structure + escaping, and the
SARIF structural validator's every error branch.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops.agent import (
    AegisAgent, _header_value, build_downloadable_artifacts, posture_score,
    write_artifacts,
)
from aegisops.plugins import ProbeRegistry
from aegisops.report import render_html, render_markdown
from aegisops.sarif import LEVEL, SECURITY_SEVERITY, render_sarif, validate_sarif


def _param(cls, cases, make):
    for name, case in cases:
        setattr(cls, f"test_{name}", make(case))
    return cls


def F(check="ssrf", severity="critical", title="T", target="http://x.example/",
      evidence="ev", why="why", fix="fix", **kw):
    f = {"check": check, "severity": severity, "title": title, "target": target,
         "evidence": evidence, "why": why, "fix": fix}
    f.update(kw)
    return f


def sevs(*spec):
    out = []
    for sev, n in spec:
        out += [{"severity": sev}] * n
    return out


# ---------------------------------------------------------------------------
# Posture score: capped per-severity deductions
# ---------------------------------------------------------------------------

SCORE_CASES = [
    ("empty_is_100", [], 100),
    ("one_critical", sevs(("critical", 1)), 84),
    ("two_critical", sevs(("critical", 2)), 68),
    ("three_critical_hits_cap", sevs(("critical", 3)), 52),
    ("ten_critical_still_capped", sevs(("critical", 10)), 52),
    ("one_high", sevs(("high", 1)), 92),
    ("three_high_hits_cap", sevs(("high", 3)), 76),
    ("nine_high_still_capped", sevs(("high", 9)), 76),
    ("one_medium", sevs(("medium", 1)), 97),
    ("three_medium", sevs(("medium", 3)), 91),
    ("four_medium_hits_cap", sevs(("medium", 4)), 90),
    ("one_low", sevs(("low", 1)), 99),
    ("five_low_hits_cap", sevs(("low", 5)), 95),
    ("twenty_low_still_capped", sevs(("low", 20)), 95),
    ("info_is_free", sevs(("info", 10)), 100),
    ("all_caps_floor_13", sevs(("critical", 8), ("high", 26), ("medium", 18),
                                ("low", 9)), 13),
    ("mixed_partial", sevs(("critical", 1), ("high", 1), ("medium", 1), ("low", 1)), 72),
    ("unknown_severity_ignored", [{"severity": "bogus"}], 100),
    ("lows_cannot_mask_critical", sevs(("critical", 1), ("low", 50)), 79),
]


class PostureScoreTests(unittest.TestCase):
    pass


def _score_make(case):
    _name, findings, expected = case

    def test(self):
        self.assertEqual(posture_score(findings), expected)

    return test


_param(PostureScoreTests, [(c[0], c) for c in SCORE_CASES], _score_make)


# ---------------------------------------------------------------------------
# Header hardening values + downloadable artifacts
# ---------------------------------------------------------------------------

HEADER_VALUE_CASES = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]


class HeaderValueTests(unittest.TestCase):
    def test_unknown_header_empty(self):
        self.assertEqual(_header_value("X-Custom"), "")


def _hv_make(case):
    name, expected = case

    def test(self):
        self.assertEqual(_header_value(name), expected)

    return test


_param(HeaderValueTests,
       [(n.lower().replace("-", "_"), (n, v)) for n, v in HEADER_VALUE_CASES], _hv_make)


def _missing(name, sev="high"):
    return F(check="security-headers", severity=sev, title=f"Missing {name} header")


def _exposed(path):
    return F(check="exposed-files", title=f"Sensitive file publicly reachable: {path}",
             target=f"http://x.example{path}")


class BuildArtifactsTests(unittest.TestCase):
    def test_no_findings_still_emits_canonical_blocks(self):
        # Defense in depth: the canonical sensitive-path blocks are
        # emitted even with no findings; header lines are not.
        arts = build_downloadable_artifacts([], ["http://x.example"])
        self.assertEqual({a["type"] for a in arts},
                         {"nginx-config", "apache-config", "patch"})
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        self.assertIn("location = /.env { return 404; }", nginx["body"])
        self.assertIn("location = /.aws/credentials { return 404; }", nginx["body"])
        self.assertNotIn("add_header", nginx["body"])

    def test_unrelated_finding_no_header_lines(self):
        arts = build_downloadable_artifacts([F()], ["http://x.example"])
        self.assertEqual({a["type"] for a in arts},
                         {"nginx-config", "apache-config", "patch"})
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        self.assertNotIn("add_header", nginx["body"])

    def test_missing_csp_emits_three_configs(self):
        arts = build_downloadable_artifacts([_missing("Content-Security-Policy")], [])
        self.assertEqual({a["type"] for a in arts}, {"nginx-config", "apache-config", "patch"})

    def test_nginx_header_line_exact(self):
        arts = build_downloadable_artifacts([_missing("Content-Security-Policy")], [])
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        self.assertIn('add_header Content-Security-Policy '
                      '"default-src \'self\'; frame-ancestors \'none\'" always;', nginx["body"])

    def test_apache_header_line_exact(self):
        arts = build_downloadable_artifacts([_missing("X-Frame-Options", "medium")], [])
        apache = next(a for a in arts if a["type"] == "apache-config")
        self.assertIn('Header always set X-Frame-Options "DENY"', apache["body"])
        self.assertIn("<IfModule mod_headers.c>", apache["body"])
        self.assertIn("</IfModule>", apache["body"])

    def test_patch_is_unified_diff(self):
        arts = build_downloadable_artifacts([_missing("X-Content-Type-Options", "low")], [])
        patch = next(a for a in arts if a["type"] == "patch")
        self.assertTrue(patch["body"].startswith("--- a/nginx.conf\n+++ b/nginx.conf\n"))
        self.assertIn('+    add_header X-Content-Type-Options "nosniff" always;', patch["body"])

    def test_exposed_path_blocks_in_all_configs(self):
        arts = build_downloadable_artifacts([_exposed("/.env")], [])
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        apache = next(a for a in arts if a["type"] == "apache-config")
        patch = next(a for a in arts if a["type"] == "patch")
        self.assertIn("location = /.env { return 404; }", nginx["body"])
        self.assertIn("location ~ /\\.(env|git|svn|aws) { return 404; }", nginx["body"])
        self.assertIn('<LocationMatch "^/.env$">', apache["body"])
        self.assertIn("Require all denied", apache["body"])
        self.assertIn("+    location = /.env { return 404; }", patch["body"])

    def test_headers_sorted_and_deduped(self):
        findings = [_missing("X-Frame-Options", "medium"), _missing("Content-Security-Policy"),
                    _missing("Content-Security-Policy")]
        arts = build_downloadable_artifacts(findings, [])
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        self.assertEqual(nginx["body"].count("add_header Content-Security-Policy"), 1)
        self.assertLess(nginx["body"].index("Content-Security-Policy"),
                        nginx["body"].index("X-Frame-Options"))

    def test_exposed_path_extracted_from_title(self):
        arts = build_downloadable_artifacts([_exposed("/.git/config")], [])
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        self.assertIn("location = /.git/config { return 404; }", nginx["body"])

    def test_security_txt_artifact(self):
        arts = build_downloadable_artifacts(
            [F(check="security-txt", severity="low", title="No security.txt disclosure contact")], [])
        self.assertEqual([a["type"] for a in arts],
                         ["nginx-config", "apache-config", "patch", "security-txt"])
        body = next(a["body"] for a in arts if a["type"] == "security-txt")
        self.assertIn("Contact: mailto:security@example.com", body)
        self.assertIn("Expires: 2027-12-31T23:59:59.000Z", body)
        self.assertIn("Preferred-Languages: en", body)
        self.assertIn("RFC 9116", body)

    def test_artifact_titles_are_filenames(self):
        arts = build_downloadable_artifacts([_missing("Content-Security-Policy")], [])
        self.assertEqual({a["title"] for a in arts},
                         {"aegisops-nginx-hardening.conf", "aegisops-apache-hardening.conf",
                          "aegisops-hardening.patch"})

    def test_bug_value_finding_pollutes_header_names(self):
        # BUG: header_names is derived from EVERY security-headers finding
        # title by stripping "Missing "/" header", so a header-VALUE finding
        # ("CSP allows 'unsafe-inline' scripts") becomes a bogus header name
        # and the generated nginx config contains an invalid add_header line
        # with an empty value. Correct: only "Missing <Name> header"
        # findings contribute header names.
        findings = [F(check="security-headers", severity="medium",
                      title="CSP allows 'unsafe-inline' scripts")]
        arts = build_downloadable_artifacts(findings, [])
        nginx = next(a for a in arts if a["type"] == "nginx-config")
        self.assertNotIn("unsafe-inline' scripts", nginx["body"])


class WriteArtifactsTests(unittest.TestCase):
    def test_filename_mapping(self):
        actions = [{"type": t, "title": "x", "body": "b\n"} for t in
                   ("nginx-config", "apache-config", "patch", "security-txt",
                    "fix-plan", "nginx-snippet", "apache-snippet")]
        with tempfile.TemporaryDirectory() as tmp:
            written = write_artifacts(actions, tmp)
            self.assertEqual({os.path.basename(p) for p in written},
                             {"aegisops-nginx-hardening.conf", "aegisops-apache-hardening.conf",
                              "aegisops-hardening.patch", "security.txt",
                              "aegisops-fix-plan.md", "aegisops-nginx-headers.txt",
                              "aegisops-apache-headers.txt"})

    def test_github_issue_slug(self):
        actions = [{"type": "github-issue", "title": "[AegisOps] JWT alg=none accepted: x",
                    "body": "b"}]
        with tempfile.TemporaryDirectory() as tmp:
            written = write_artifacts(actions, tmp)
            # Slug maps each non-alphanumeric char to '-' individually,
            # so "] " and ": " each become a double dash.
            self.assertEqual(os.path.basename(written[0]),
                             "issue-aegisops--jwt-alg-none-accepted--x.md")

    def test_slug_truncated_to_60(self):
        actions = [{"type": "github-issue", "title": "a" * 100, "body": "b"}]
        with tempfile.TemporaryDirectory() as tmp:
            name = os.path.basename(write_artifacts(actions, tmp)[0])
            self.assertEqual(name, "issue-" + "a" * 60 + ".md")

    def test_unknown_type_skipped(self):
        actions = [{"type": "mystery", "title": "x", "body": "b"}]
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(write_artifacts(actions, tmp), [])

    def test_duplicate_names_suffixed(self):
        actions = [{"type": "patch", "title": "x", "body": "1"},
                   {"type": "patch", "title": "y", "body": "2"},
                   {"type": "patch", "title": "z", "body": "3"}]
        with tempfile.TemporaryDirectory() as tmp:
            names = [os.path.basename(p) for p in write_artifacts(actions, tmp)]
            self.assertEqual(names, ["aegisops-hardening.patch",
                                     "aegisops-hardening-2.patch",
                                     "aegisops-hardening-3.patch"])

    def test_body_newline_normalized(self):
        actions = [{"type": "patch", "title": "x", "body": "no-newline"},
                   {"type": "fix-plan", "title": "y", "body": "has-newline\n"}]
        with tempfile.TemporaryDirectory() as tmp:
            written = write_artifacts(actions, tmp)
            self.assertEqual(open(written[0]).read(), "no-newline\n")
            self.assertEqual(open(written[1]).read(), "has-newline\n")

    def test_creates_nested_outdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "a", "b")
            written = write_artifacts([{"type": "patch", "title": "x", "body": "b"}], out)
            self.assertTrue(os.path.isfile(written[0]))


# ---------------------------------------------------------------------------
# Planner: dedupe, ranking math, config merge
# ---------------------------------------------------------------------------

class PlanTests(unittest.TestCase):
    def agent_with(self, findings):
        agent = AegisAgent(["http://x.example"], log=lambda *_: None)
        agent.findings = findings
        agent.plan()
        return agent

    def test_dedupe_same_title_target_keeps_first(self):
        agent = self.agent_with([F(title="Dup", evidence="first"),
                                 F(title="Dup", evidence="second")])
        self.assertEqual(len(agent.findings), 1)
        self.assertEqual(agent.findings[0]["evidence"], "first")

    def test_same_title_different_target_kept(self):
        agent = self.agent_with([F(title="Dup", target="http://a.example/"),
                                 F(title="Dup", target="http://b.example/")])
        self.assertEqual(len(agent.findings), 2)

    def test_severity_ranking_order(self):
        findings = [F(check="info-leak", severity="info", title="i"),
                    F(check="robots-disclosure", severity="low", title="l"),
                    F(check="cors", severity="medium", title="m"),
                    F(check="reflection", severity="high", title="h"),
                    F(check="ssrf", severity="critical", title="c")]
        agent = self.agent_with(findings)
        self.assertEqual([f["title"] for f in agent.findings], ["c", "h", "m", "l", "i"])

    def test_priority_math_severity_plus_exposure(self):
        agent = self.agent_with([F(check="ssrf", severity="critical", title="s"),
                                 F(check="dependencies", severity="critical", title="d")])
        by_title = {f["title"]: f["priority"] for f in agent.findings}
        self.assertEqual(by_title["s"], 100 + 15)
        self.assertEqual(by_title["d"], 100 + 8)

    def test_priority_recurrence_bonus(self):
        findings = [F(check="cookies", severity="medium", title=f"c{i}",
                      target=f"http://x.example/{i}") for i in range(3)]
        agent = self.agent_with(findings)
        # weight 30 + bonus 5 + 5*(3-1) = 45 each
        self.assertTrue(all(f["priority"] == 45 for f in agent.findings))

    def test_tie_break_title_then_target(self):
        findings = [F(check="cors", severity="high", title="B", target="http://b.example/"),
                    F(check="cors", severity="high", title="A", target="http://z.example/"),
                    F(check="cors", severity="high", title="A", target="http://a.example/")]
        agent = self.agent_with(findings)
        self.assertEqual([(f["title"], f["target"]) for f in agent.findings],
                         [("A", "http://a.example/"), ("A", "http://z.example/"),
                          ("B", "http://b.example/")])

    def test_config_twin_merges_into_runtime(self):
        runtime = F(check="security-headers", severity="high",
                    title="Missing Content-Security-Policy header", evidence="live")
        config = F(check="security-headers", severity="high",
                   title="Missing Content-Security-Policy header",
                   evidence="nginx config sets no CSP (config scan)", source="config")
        agent = self.agent_with([runtime, config])
        self.assertEqual(len(agent.findings), 1)
        merged = agent.findings[0]
        self.assertEqual(merged["source"], "runtime+config")
        self.assertEqual(merged["config_evidence"], "nginx config sets no CSP (config scan)")
        self.assertEqual(merged["evidence"], "live")

    def test_config_before_runtime_still_merges(self):
        config = F(check="cors", severity="medium", title="CORS allows any origin (*)",
                   evidence="cfg", source="config")
        runtime = F(check="cors", severity="medium", title="CORS allows any origin (*)",
                    evidence="live")
        agent = self.agent_with([config, runtime])
        self.assertEqual(len(agent.findings), 1)
        self.assertEqual(agent.findings[0]["source"], "runtime+config")

    def test_unmatched_config_stands_alone(self):
        config = F(check="config-dockerfile", severity="high",
                   title="Dockerfile runs as root (no non-root USER)", source="config")
        agent = self.agent_with([config])
        self.assertEqual(len(agent.findings), 1)
        self.assertEqual(agent.findings[0]["source"], "config")

    def test_plan_annotates_standards(self):
        agent = self.agent_with([F(check="ssrf")])
        f = agent.findings[0]
        self.assertTrue(f["owasp"].startswith("A10:2021"))
        self.assertIn("CWE-918", f["cwe"])
        self.assertIn("CIS 13.4", f["cis"])
        self.assertIn("CC6.6", f["soc2"])
        self.assertIn("T1552.005", f["attack"])
        self.assertEqual(f["kev"]["kev"], "class")

    def test_plan_trace_names_top_finding(self):
        agent = self.agent_with([F(title="TopTitle")])
        self.assertTrue(any("TopTitle" in t["message"] for t in agent.trace))

    def test_plan_empty_findings(self):
        agent = self.agent_with([])
        self.assertEqual(agent.findings, [])
        self.assertTrue(any("none" in t["message"] for t in agent.trace))


# ---------------------------------------------------------------------------
# Act: remediation artifacts from ranked findings
# ---------------------------------------------------------------------------

class ActTests(unittest.TestCase):
    def act_with(self, findings, targets=("http://x.example",)):
        agent = AegisAgent(list(targets), log=lambda *_: None)
        agent.findings = findings
        return agent.act()

    def test_critical_becomes_github_issue(self):
        actions = self.act_with([F(severity="critical", title="SSRF hole")])
        issues = [a for a in actions if a["type"] == "github-issue"]
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["title"], "[AegisOps] SSRF hole")
        for needle in ("**Target:** http://x.example/", "**Severity:** critical",
                       "**Evidence:** ev", "**Why it matters:** why", "**Fix:** fix",
                       "Filed autonomously by AegisOps"):
            self.assertIn(needle, issues[0]["body"])

    def test_high_becomes_github_issue(self):
        actions = self.act_with([F(severity="high", title="H")])
        self.assertEqual(len([a for a in actions if a["type"] == "github-issue"]), 1)

    def test_medium_non_header_gets_no_issue(self):
        actions = self.act_with([F(check="cors", severity="medium", title="M")])
        self.assertEqual([a for a in actions if a["type"] == "github-issue"], [])
        self.assertEqual([a for a in actions if a["type"] == "header-snippet"], [])

    def test_low_header_finding_gets_snippet(self):
        actions = self.act_with([_missing("X-Content-Type-Options", "low")])
        snippets = [a for a in actions if a["type"] == "header-snippet"]
        self.assertEqual(len(snippets), 1)
        self.assertEqual(snippets[0]["body"], "fix")

    def test_header_snippets_sorted_with_values(self):
        findings = [_missing("X-Frame-Options", "medium"), _missing("Content-Security-Policy")]
        actions = self.act_with(findings)
        nginx = next(a for a in actions if a["type"] == "nginx-snippet")
        self.assertEqual(nginx["body"].splitlines()[0],
                         'add_header Content-Security-Policy '
                         '"default-src \'self\'; frame-ancestors \'none\'" always;')
        apache = next(a for a in actions if a["type"] == "apache-snippet")
        self.assertIn('Header always set X-Frame-Options "DENY"', apache["body"])

    def test_fix_plan_numbered_with_retest(self):
        findings = [F(title="First", severity="critical"), F(title="Second", severity="low")]
        actions = self.act_with(findings, targets=("http://a.example", "http://b.example"))
        plan = next(a for a in actions if a["type"] == "fix-plan")
        self.assertIn("1. [CRITICAL] First — fix", plan["body"])
        self.assertIn("2. [LOW] Second — fix", plan["body"])
        self.assertIn("python -m aegisops.agent http://a.example", plan["body"])
        self.assertIn("python -m aegisops.agent http://b.example", plan["body"])

    def test_no_findings_no_fix_plan(self):
        actions = self.act_with([])
        types = {a["type"] for a in actions}
        self.assertNotIn("fix-plan", types)
        self.assertNotIn("github-issue", types)
        # Canonical hardening configs are still offered.
        self.assertEqual(types, {"nginx-config", "apache-config", "patch"})

    def test_act_includes_downloadable_configs(self):
        actions = self.act_with([_missing("Content-Security-Policy")])
        self.assertIn("nginx-config", {a["type"] for a in actions})


# ---------------------------------------------------------------------------
# Probe task composition + probe isolation
# ---------------------------------------------------------------------------

class ProbeTasksTests(unittest.TestCase):
    def names(self, agent, url="http://x.example"):
        return [n for n, _fn in agent._probe_tasks(url, {})]

    def test_passive_http_exact_set(self):
        agent = AegisAgent(["http://x.example"], passive=True, log=lambda *_: None)
        self.assertEqual(self.names(agent),
                         ["security-headers", "cookies", "cache", "security-txt"])

    def test_passive_https_adds_tls(self):
        agent = AegisAgent(["https://x.example"], passive=True, log=lambda *_: None)
        names = self.names(agent, "https://x.example")
        self.assertIn("tls", names)
        self.assertIn("https-redirect", names)

    def test_full_http_has_runtime_probes_no_tls_no_auth(self):
        # v14: default is safe; full-mode probe list needs passive=False.
        agent = AegisAgent(["http://x.example"], passive=False, log=lambda *_: None)
        names = self.names(agent)
        for expected in ("exposed-files", "cors", "ssrf", "jwt-none", "race",
                         "monitoring", "openapi-exposure", "error-disclosure"):
            self.assertIn(expected, names)
        self.assertNotIn("tls", names)
        self.assertNotIn("auth-session", names)
        self.assertNotIn("honeytoken", names)

    def test_full_https_adds_tls(self):
        agent = AegisAgent(["https://x.example"], log=lambda *_: None)
        self.assertIn("tls", self.names(agent, "https://x.example"))

    def test_auth_pack_gated_on_profile(self):
        agent = AegisAgent(["http://x.example"], auth={"username": "a", "password": "b"},
                           passive=False, log=lambda *_: None)
        names = self.names(agent)
        for expected in ("auth-session", "authz-boundary", "auth-lockout"):
            self.assertIn(expected, names)

    def test_honeytoken_gated_on_canary_url(self):
        agent = AegisAgent(["http://x.example"], canary_log_url="http://x.example/log",
                           passive=False, log=lambda *_: None)
        self.assertIn("honeytoken", self.names(agent))

    def test_plugin_included_in_full_mode(self):
        agent = AegisAgent(["http://x.example"], passive=False, log=lambda *_: None)
        registry = ProbeRegistry()
        registry.register("my-probe", lambda base: [], owasp="A05", cwe="CWE-200")
        agent._plugin_registry = registry
        self.assertIn("my-probe", self.names(agent))

    def test_auth_plugin_skipped_without_profile(self):
        agent = AegisAgent(["http://x.example"], passive=False, log=lambda *_: None)
        registry = ProbeRegistry()
        registry.register("auth-probe", lambda base: [], owasp="A07", cwe="CWE-307",
                          auth=True)
        agent._plugin_registry = registry
        self.assertNotIn("auth-probe", self.names(agent))

    def test_auth_plugin_included_with_profile(self):
        agent = AegisAgent(["http://x.example"], auth={"username": "a", "password": "b"},
                           passive=False, log=lambda *_: None)
        registry = ProbeRegistry()
        registry.register("auth-probe", lambda base: [], owasp="A07", cwe="CWE-307",
                          auth=True)
        agent._plugin_registry = registry
        self.assertIn("auth-probe", self.names(agent))

    def test_bug_passive_plugin_never_runs_in_passive_mode(self):
        # BUG: _probe_tasks returns early in passive mode, before the
        # plugin block, so a plugin registered passive=True (declared
        # third-party-safe, like the shipped server-banner example) never
        # runs in a passive scan — the `probe["passive"] or not self.passive`
        # condition in the plugin loop is unreachable for passive=True.
        # Correct: passive-flagged plugins join the passive task set.
        agent = AegisAgent(["http://x.example"], passive=True, log=lambda *_: None)
        registry = ProbeRegistry()
        registry.register("banner", lambda base: [], owasp="A05", cwe="CWE-200",
                          passive=True)
        agent._plugin_registry = registry
        self.assertIn("banner", self.names(agent))

    def test_parallel_clamped_to_at_least_one(self):
        self.assertEqual(AegisAgent([], parallel=0, log=lambda *_: None).parallel, 1)
        self.assertEqual(AegisAgent([], parallel=-5, log=lambda *_: None).parallel, 1)
        self.assertEqual(AegisAgent([], parallel=4, log=lambda *_: None).parallel, 4)


class RunProbeTests(unittest.TestCase):
    def setUp(self):
        self.agent = AegisAgent(["http://x.example"], log=lambda *_: None)

    def test_findings_get_source_and_bundle(self):
        _n, findings, _r, elapsed = self.agent._run_probe(
            "http://x.example", "ssrf", lambda: [F()])
        self.assertEqual(findings[0]["source"], "runtime")
        self.assertIn("sha256", findings[0]["evidenceBundle"])
        self.assertGreaterEqual(elapsed, 0)

    def test_preset_source_preserved(self):
        _n, findings, _r, _e = self.agent._run_probe(
            "http://x.example", "x", lambda: [F(source="config")])
        self.assertEqual(findings[0]["source"], "config")

    def test_crashing_probe_becomes_info_finding(self):
        def boom():
            raise ValueError("kaboom")

        _n, findings, _r, _e = self.agent._run_probe("http://x.example", "ssrf", boom)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertEqual(findings[0]["title"], "Probe 'ssrf' errored")
        self.assertEqual(findings[0]["evidence"], "probe raised an exception")
        self.assertIn("ValueError: kaboom", findings[0]["detail"])

    def test_none_return_is_empty(self):
        _n, findings, _r, _e = self.agent._run_probe(
            "http://x.example", "x", lambda: None)
        self.assertEqual(findings, [])


# ---------------------------------------------------------------------------
# Estate rollup math
# ---------------------------------------------------------------------------

class EstateRollupTests(unittest.TestCase):
    def rollup(self, targets, findings):
        agent = AegisAgent(targets, log=lambda *_: None)
        agent.findings = findings
        return agent.estate_rollup()

    def test_single_clean_target(self):
        estate = self.rollup(["http://a.example"], [])
        self.assertEqual(estate["estateScore"], 100)
        self.assertEqual(estate["perTarget"]["http://a.example"]["score"], 100)

    def test_worst_target_weighted_half(self):
        findings = [F(target="http://b.example/.env") for _ in range(3)]
        # b: 3 criticals -> 52; a: 100; estate = round(0.5*52 + 0.5*76) = 64
        estate = self.rollup(["http://a.example", "http://b.example"], findings)
        self.assertEqual(estate["perTarget"]["http://b.example"]["score"], 52)
        self.assertEqual(estate["estateScore"], 64)

    def test_subpath_findings_attributed(self):
        findings = [F(target="http://a.example/.env")]
        estate = self.rollup(["http://a.example"], findings)
        self.assertEqual(estate["perTarget"]["http://a.example"]["findings"], 1)

    def test_unrelated_target_ignored(self):
        findings = [F(target="http://elsewhere.example/.env")]
        estate = self.rollup(["http://a.example"], findings)
        self.assertEqual(estate["perTarget"]["http://a.example"]["findings"], 0)

    def test_counts_by_severity(self):
        findings = [F(severity="critical"), F(severity="high"), F(severity="high")]
        estate = self.rollup(["http://x.example"], findings)
        self.assertEqual(estate["perTarget"]["http://x.example"]["counts"],
                         {"critical": 1, "high": 2})

    def test_formula_string(self):
        estate = self.rollup(["http://a.example"], [])
        self.assertEqual(estate["formula"],
                         "round(0.5 * worst-target score + 0.5 * mean target score)")

    def test_no_targets_scores_100(self):
        self.assertEqual(self.rollup([], [])["estateScore"], 100)

    def test_bug_port_prefix_collision_misattributes(self):
        # BUG: estate_rollup attributes findings with startswith(url), so
        # target http://127.0.0.1:8771 also claims findings of
        # http://127.0.0.1:87712 (port-prefix collision). Correct:
        # attribution must respect the URL boundary (exact or url + "/").
        findings = [F(target="http://127.0.0.1:87712/.env")]
        estate = self.rollup(["http://127.0.0.1:8771", "http://127.0.0.1:87712"], findings)
        self.assertEqual(estate["perTarget"]["http://127.0.0.1:8771"]["findings"], 0)


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------

def _result(findings=None, **kw):
    result = {"score": 13, "findings": findings if findings is not None else [F()],
              "actions": [], "trace": [{"phase": "START", "message": "go"}]}
    result.update(kw)
    return result


class MarkdownReportTests(unittest.TestCase):
    def test_header_and_score(self):
        md = render_markdown(_result())
        self.assertTrue(md.startswith("# AegisOps Security Posture Report"))
        self.assertIn("**Posture score:** 13/100", md)

    def test_severity_count_table(self):
        findings = [F(severity="critical"), F(severity="critical", title="T2"),
                    F(severity="low", title="T3")]
        md = render_markdown(_result(findings))
        self.assertIn("| critical | 2 |", md)
        self.assertIn("| high | 0 |", md)
        self.assertIn("| low | 1 |", md)
        self.assertIn("| info | 0 |", md)

    def test_finding_block_fields(self):
        f = F(title="Big Hole", priority=115, owasp="A10:2021 SSRF", cwe="CWE-918 SSRF",
              cis=["CIS 13.4"], soc2=["CC6.6"], attack="T1552.005 Cloud Metadata")
        md = render_markdown(_result([f]))
        self.assertIn("### [CRITICAL] Big Hole", md)
        self.assertIn("- **Target:** `http://x.example/`", md)
        self.assertIn("**Priority:** 115", md)
        self.assertIn("**OWASP/CWE:** A10:2021 SSRF · CWE-918 SSRF", md)
        self.assertIn("CIS 13.4 · SOC 2 CC6.6", md)
        self.assertIn("- **MITRE ATT&CK:** T1552.005 Cloud Metadata", md)
        self.assertIn("- **Evidence:** ev", md)
        self.assertIn("- **Fix:** fix", md)

    def test_kev_line_only_when_note_present(self):
        without = render_markdown(_result([F()]))
        self.assertNotIn("Threat intel", without)
        f = F(kev={"kev": "class", "note": "Actively exploited weakness class: CVE-1"})
        self.assertIn("- **Threat intel:** Actively exploited weakness class: CVE-1",
                      render_markdown(_result([f])))

    def test_trace_lines(self):
        md = render_markdown(_result(trace=[{"phase": "PLAN", "message": "ranked"}]))
        self.assertIn("- `[PLAN]` ranked", md)

    def test_estate_section(self):
        estate = {"estateScore": 30, "formula": "round(0.5 * worst + 0.5 * mean)",
                  "perTarget": {"http://a.example": {"score": 13, "findings": 49}}}
        md = render_markdown(_result(estate=estate))
        self.assertIn("## Estate rollup", md)
        self.assertIn("**Estate score:** 30/100", md)
        self.assertIn("| http://a.example | 13 | 49 |", md)

    def test_no_estate_section_without_estate(self):
        self.assertNotIn("## Estate rollup", render_markdown(_result()))

    def test_artifacts_section_fenced(self):
        actions = [{"type": "patch", "title": "aegisops-hardening.patch", "body": "--- a"}]
        md = render_markdown(_result(actions=actions))
        self.assertIn("## Remediation artifacts (1)", md)
        self.assertIn("### patch: aegisops-hardening.patch", md)
        self.assertIn("```\n--- a\n```", md)

    def test_verify_section_counts(self):
        verify = {"resolved": ["a", "b"], "still_open": ["c"], "new": []}
        md = render_markdown(_result(verify=verify))
        self.assertIn("## Verification loop", md)
        self.assertIn("- Resolved: 2", md)
        self.assertIn("- Still open: 1", md)
        self.assertIn("- Newly introduced: 0", md)

    def test_fix_survival_lines(self):
        verify = {"resolved": [], "still_open": [], "new": [],
                  "fixSurvival": {"summary": "fixes survived 3/4 sibling mutations",
                                  "per_check": {"jwt-none": [
                                      {"mutation": "a", "breached": False},
                                      {"mutation": "b", "breached": True}]},
                                  "breached": [{"check": "jwt-none", "mutation": "b",
                                                "detail": "-> 200"}]}}
        md = render_markdown(_result(verify=verify))
        self.assertIn("### Fix-survival self-test: fixes survived 3/4 sibling mutations", md)
        self.assertIn("- jwt-none: 1/2 mutations resisted", md)
        self.assertIn("BREACHED jwt-none: b (-> 200)", md)

    def test_risk_section_only_with_paths(self):
        risk = {"paths": [{"impact": "pii", "blast_radius": 90, "records": [100, 10000],
                           "likelihood": [0.2, 0.6], "low_usd": 3380, "high_usd": 1014000}],
                "estate": {"low_usd": 3380, "high_usd": 1014000, "note": "ESTIMATE."},
                "methodology": "records x $169"}
        md = render_markdown(_result(risk=risk))
        self.assertIn("## Risk in money", md)
        self.assertIn("$3,380 – $1,014,000", md)
        self.assertNotIn("## Risk in money", render_markdown(_result(risk={"paths": []})))

    def test_attack_paths_section(self):
        paths = [{"blast_radius": 100, "entry": "unauthenticated", "impact": "code-execution",
                  "narrative": "SSTI → CODE EXECUTION", "steps": [], "checks": []}]
        md = render_markdown(_result(attackPaths=paths))
        self.assertIn("## Attack paths", md)
        self.assertIn("**Blast radius 100**", md)

    def test_compliance_section_always_present(self):
        self.assertIn("## Compliance + threat-intel mapping", render_markdown(_result()))

    def test_empty_findings(self):
        md = render_markdown(_result([]))
        self.assertIn("## Findings (0)", md)
        self.assertTrue(md.endswith("verify closure._\n"))


# ---------------------------------------------------------------------------
# HTML renderer
# ---------------------------------------------------------------------------

class HtmlReportTests(unittest.TestCase):
    def test_doctype_title_and_score(self):
        html = render_html(_result())
        self.assertTrue(html.startswith("<!doctype html>"))
        self.assertIn("<title>AegisOps Report — 13/100</title>", html)
        self.assertIn("<span class='score'>13/100</span>", html)

    def test_severity_badges(self):
        findings = [F(severity="critical"), F(severity="low", title="T2")]
        html = render_html(_result(findings))
        self.assertIn("critical: 1 · high: 0 · medium: 0 · low: 1 · info: 0", html)

    def test_filter_buttons_all_plus_severities(self):
        html = render_html(_result())
        for sev in ("all", "critical", "high", "medium", "low", "info"):
            self.assertIn(f"data-filter='{sev}'", html)
        self.assertIn("critical (1)", html)

    def test_filter_script_wired(self):
        html = render_html(_result())
        self.assertIn("querySelectorAll('.fbtn[data-filter]')", html)
        self.assertIn("r.getAttribute('data-sev') === f", html)

    def test_finding_row_attributes(self):
        html = render_html(_result([F(check="ssrf", severity="critical")]))
        self.assertIn("<tr data-sev='critical' data-check='ssrf'>", html)
        self.assertIn("<td class='sev-critical'>CRITICAL</td>", html)

    def test_title_escaped(self):
        html = render_html(_result([F(title="<script>alert(1)</script>")]))
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_evidence_and_fix_escaped(self):
        html = render_html(_result([F(evidence="a & b <c>", fix="use \"quotes\"")]))
        self.assertIn("a &amp; b &lt;c&gt;", html)
        self.assertIn("use &quot;quotes&quot;", html)

    def test_check_attribute_escaped(self):
        html = render_html(_result([F(check="x'y")]))
        self.assertIn("data-check='x&#x27;y'", html)

    def test_print_css_and_button(self):
        html = render_html(_result())
        self.assertIn("@media print", html)
        self.assertIn(".fbtn,.noprint{display:none}", html)
        self.assertIn("onclick='window.print()'", html)

    def test_trace_escaped(self):
        html = render_html(_result(trace=[{"phase": "PLAN", "message": "<b>ranked</b>"}]))
        self.assertIn("&lt;b&gt;ranked&lt;/b&gt;", html)

    def test_estate_card(self):
        estate = {"estateScore": 30, "formula": "f<ormula",
                  "perTarget": {"http://a.example": {"score": 13, "findings": 49}}}
        html = render_html(_result(estate=estate))
        self.assertIn("Estate rollup — 30/100", html)
        self.assertIn("<td>13/100</td><td>49</td>", html)
        self.assertIn("f&lt;ormula", html)

    def test_risk_card_estimate_label(self):
        risk = {"paths": [{"impact": "pii", "blast_radius": 90,
                           "low_usd": 3380, "high_usd": 1014000}],
                "estate": {"low_usd": 3380, "high_usd": 1014000},
                "methodology": "records × $169 (IBM)"}
        html = render_html(_result(risk=risk))
        self.assertIn("Risk in money (ESTIMATE)", html)
        self.assertIn("$3,380 – $1,014,000", html)
        self.assertIn("Estate planning range: $3,380 – $1,014,000/yr", html)

    def test_paths_card_caps_at_ten_rows(self):
        paths = [{"blast_radius": 100 - i, "impact": "pii", "entry": "unauthenticated",
                  "narrative": f"path {i}", "steps": [], "checks": []} for i in range(12)]
        html = render_html(_result(attackPaths=paths))
        self.assertIn("Attack paths — how findings combine into breaches", html)
        self.assertIn("<svg", html)
        self.assertIn("path 9", html)
        self.assertNotIn("path 10", html)

    def test_timings_sorted_desc_capped_twelve(self):
        timings = [{"probe": f"p{i}", "seconds": i / 10, "findings": 0} for i in range(15)]
        html = render_html(_result(probeTimings=timings))
        self.assertIn("Probe timings (slowest 12)", html)
        self.assertLess(html.index("p14"), html.index("p13"))
        self.assertNotIn(">p0<", html)

    def test_verify_card_with_survival_breach(self):
        verify = {"resolved": ["a"], "still_open": [], "new": ["b"],
                  "fixSurvival": {"summary": "fixes survived 3/4 sibling mutations",
                                  "breached": [{"check": "jwt-none", "mutation": "alg None"}]}}
        html = render_html(_result(verify=verify))
        self.assertIn("Resolved: 1 · Still open: 0 · Newly introduced: 1", html)
        self.assertIn("breached: jwt-none:alg None", html)

    def test_actions_cards_escaped(self):
        actions = [{"type": "patch", "title": "p", "body": "<b>diff</b>"}]
        html = render_html(_result(actions=actions))
        self.assertIn("<pre>&lt;b&gt;diff&lt;/b&gt;</pre>", html)

    def test_empty_findings(self):
        html = render_html(_result([]))
        self.assertIn("Findings (0)", html)
        self.assertNotIn("data-sev=", html)


# ---------------------------------------------------------------------------
# SARIF render + validator branches
# ---------------------------------------------------------------------------

class SarifRenderTests(unittest.TestCase):
    def test_empty_result_valid(self):
        doc = render_sarif({"score": 100, "findings": []})
        self.assertEqual(validate_sarif(doc), [])
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["rules"], [])
        self.assertEqual(run["results"], [])
        self.assertEqual(run["properties"], {"postureScore": 100, "findingCount": 0})

    def test_top_level_shape(self):
        doc = render_sarif(_result())
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        driver = doc["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "AegisOps")
        self.assertTrue(driver["version"])
        self.assertEqual(doc["runs"][0]["invocations"], [{"executionSuccessful": True}])

    def test_rules_deduped_per_check_and_sorted(self):
        findings = [F(check="ssrf", title="A"), F(check="ssrf", title="B"),
                    F(check="cors", severity="high", title="C")]
        doc = render_sarif(_result(findings))
        ids = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(ids, ["aegisops/cors", "aegisops/ssrf"])
        self.assertEqual(len(doc["runs"][0]["results"]), 3)

    def test_rule_fields_from_first_finding(self):
        f = F(check="cache-key", severity="high", why="poisoning why", fix="vary fix",
              owasp="A04:2021 Insecure Design", cwe="CWE-444 Cache Poisoning")
        rule = render_sarif(_result([f]))["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["name"], "cache_key")
        self.assertEqual(rule["shortDescription"], {"text": "AegisOps check: cache-key"})
        self.assertEqual(rule["fullDescription"], {"text": "poisoning why"})
        self.assertEqual(rule["help"], {"text": "vary fix"})
        self.assertEqual(rule["defaultConfiguration"], {"level": "error"})
        self.assertEqual(rule["properties"]["security-severity"], "8.0")
        self.assertIn("a04:2021", rule["properties"]["tags"])
        self.assertIn("cwe-444", rule["properties"]["tags"])

    def test_result_fields(self):
        f = F(title="SSRF hole", evidence="canary read", priority=115,
              owasp="A10:2021", cwe="CWE-918")
        res = render_sarif(_result([f]))["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "aegisops/ssrf")
        self.assertEqual(res["kind"], "fail")
        self.assertEqual(res["message"], {"text": "SSRF hole — canary read"})
        loc = res["locations"][0]
        self.assertEqual(loc["physicalLocation"]["artifactLocation"]["uri"], "http://x.example/")
        self.assertEqual(loc["logicalLocations"], [{"name": "ssrf", "kind": "module"}])
        self.assertEqual(res["properties"]["priority"], 115)
        self.assertEqual(res["properties"]["severity"], "critical")

    def test_fingerprint_is_sha256_prefix_of_key(self):
        f = F()
        res = render_sarif(_result([f]))["runs"][0]["results"][0]
        expected = hashlib.sha256(b"ssrf|T|http://x.example/").hexdigest()[:32]
        self.assertEqual(res["partialFingerprints"], {"aegisops/v1": expected})

    def test_fingerprint_stable_and_target_sensitive(self):
        a = render_sarif(_result([F()]))["runs"][0]["results"][0]
        b = render_sarif(_result([F()]))["runs"][0]["results"][0]
        c = render_sarif(_result([F(target="http://y.example/")]))["runs"][0]["results"][0]
        self.assertEqual(a["partialFingerprints"], b["partialFingerprints"])
        self.assertNotEqual(a["partialFingerprints"], c["partialFingerprints"])

    def test_verify_block_counts(self):
        result = _result(verify={"resolved": ["a", "b"], "still_open": ["c"], "new": []})
        props = render_sarif(result)["runs"][0]["properties"]
        self.assertEqual(props["verify"],
                         {"resolved": 2, "stillOpen": 1, "newlyIntroduced": 0})

    def test_unknown_check_defaults(self):
        f = F(check="mystery", severity="weird")
        res = render_sarif(_result([f]))["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "aegisops/mystery")
        self.assertEqual(res["level"], "warning")


LEVEL_CASES = [("critical", "error", "9.5"), ("high", "error", "8.0"),
               ("medium", "warning", "5.5"), ("low", "note", "3.0"),
               ("info", "note", "0.0")]


def _level_make(case):
    sev, level, score = case

    def test(self):
        doc = render_sarif(_result([F(severity=sev)]))
        res = doc["runs"][0]["results"][0]
        rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(res["level"], level)
        self.assertEqual(LEVEL[sev], level)
        self.assertEqual(rule["properties"]["security-severity"], score)
        self.assertEqual(SECURITY_SEVERITY[sev], score)

    return test


_param(SarifRenderTests, [(f"level_{s}", (s, l, sc)) for s, l, sc in LEVEL_CASES], _level_make)


def _valid_doc():
    return render_sarif(_result([F()]))


VALIDATE_CASES = [
    ("not_an_object", "nope", "document is not an object"),
    ("wrong_version", lambda d: d.update(version="2.0.0"), "version must be 2.1.0"),
    ("wrong_schema", lambda d: d.update(**{"$schema": "https://example.com/x.json"}),
     "$schema missing or unexpected"),
    ("runs_missing", lambda d: d.pop("runs"), "runs missing or empty"),
    ("runs_empty", lambda d: d.update(runs=[]), "runs missing or empty"),
    ("driver_name_missing",
     lambda d: d["runs"][0]["tool"]["driver"].pop("name"), "tool.driver.name missing"),
    ("rule_without_id",
     lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].pop("id"), "rule without id"),
    ("duplicate_rule_id",
     lambda d: d["runs"][0]["tool"]["driver"]["rules"].append(
         dict(d["runs"][0]["tool"]["driver"]["rules"][0])), "duplicate rule id"),
    ("rule_missing_short_description",
     lambda d: d["runs"][0]["tool"]["driver"]["rules"][0].pop("shortDescription"),
     "missing shortDescription"),
    ("result_unknown_rule",
     lambda d: d["runs"][0]["results"][0].update(ruleId="aegisops/nope"), "not in rules"),
    ("result_bad_level",
     lambda d: d["runs"][0]["results"][0].update(level="fatal"), "invalid level fatal"),
    ("result_missing_message",
     lambda d: d["runs"][0]["results"][0].pop("message"), "message.text missing"),
    ("result_no_locations",
     lambda d: d["runs"][0]["results"][0].update(locations=[]), "no locations"),
    ("result_missing_uri",
     lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
     ["artifactLocation"].update(uri=""), "location uri missing"),
]


class SarifValidateTests(unittest.TestCase):
    def test_valid_document_passes(self):
        self.assertEqual(validate_sarif(_valid_doc()), [])


def _validate_make(case):
    _name, mutate, needle = case

    def test(self):
        if isinstance(mutate, str):
            errors = validate_sarif(mutate)
        else:
            doc = json.loads(json.dumps(_valid_doc()))
            mutate(doc)
            errors = validate_sarif(doc)
        self.assertTrue(any(needle in e for e in errors), f"{needle!r} not in {errors}")

    return test


_param(SarifValidateTests, [(c[0], c) for c in VALIDATE_CASES], _validate_make)


if __name__ == "__main__":
    unittest.main()
