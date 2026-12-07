"""AegisOps v10 tests: pure detector evaluators + transport units.

Every evaluator is exercised on fire / silent / boundary inputs so each
policy branch is pinned without a live server. Parametric cases are
generated as named unittest methods via setattr loops.
"""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools
from aegisops.tools import (
    _b64url, _cert_name, _cookie_value, _headers_dict, _hostname_matches,
    _parse_csp, _session_cookie, check_cache_headers, check_cookies,
    check_header_values, check_security_headers, evaluate_error_body,
    evaluate_monitoring, evaluate_openapi, evaluate_robots,
    evaluate_security_txt, evaluate_tls_observations, extract_script_srcs,
    parse_package_json, parse_requirements, parse_security_txt,
)

URL = "http://target.example/"


def titles(findings):
    return [f["title"] for f in findings]


def title_sev(findings):
    return sorted((f["title"], f["severity"]) for f in findings)


def _param(cls, cases, make):
    for name, case in cases:
        setattr(cls, f"test_{name}", make(case))
    return cls


# ---------------------------------------------------------------------------
# CSP parsing
# ---------------------------------------------------------------------------

class ParseCspTests(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(_parse_csp(""), {})

    def test_none(self):
        self.assertEqual(_parse_csp(None), {})

    def test_directive_without_values(self):
        self.assertEqual(_parse_csp("default-src"), {"default-src": []})

    def test_keys_and_values_lowercased(self):
        parsed = _parse_csp("SCRIPT-SRC 'SELF' HTTPS://CDN.EXAMPLE")
        self.assertEqual(parsed, {"script-src": ["'self'", "https://cdn.example"]})

    def test_multiple_directives_and_stray_semicolons(self):
        parsed = _parse_csp(" default-src 'self' ;; img-src data: ; ")
        self.assertEqual(parsed, {"default-src": ["'self'"], "img-src": ["data:"]})

    def test_duplicate_directive_last_wins(self):
        parsed = _parse_csp("script-src 'none'; script-src 'self'")
        self.assertEqual(parsed["script-src"], ["'self'"])

    def test_quoted_tokens_preserved(self):
        parsed = _parse_csp("default-src 'self' 'unsafe-inline'")
        self.assertIn("'unsafe-inline'", parsed["default-src"])


# ---------------------------------------------------------------------------
# Header value analysis (presence is not protection)
# ---------------------------------------------------------------------------

HV_CASES = [
    # (headers, expected sorted [(title, severity)])
    ("csp_unsafe_inline_script",
     {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"},
     [("CSP allows 'unsafe-inline' scripts", "medium")]),
    ("csp_unsafe_inline_via_default_src",
     {"Content-Security-Policy": "default-src 'unsafe-inline'"},
     [("CSP allows 'unsafe-inline' scripts", "medium")]),
    ("csp_unsafe_inline_style_only_is_silent_on_scripts",
     {"Content-Security-Policy": "style-src 'unsafe-inline'"},
     [("CSP sets neither default-src nor script-src", "low")]),
    ("csp_unsafe_eval",
     {"Content-Security-Policy": "script-src 'unsafe-eval'"},
     [("CSP allows 'unsafe-eval'", "medium")]),
    ("csp_wildcard_script_src",
     {"Content-Security-Policy": "script-src *"},
     [("CSP script source is wildcard (*)", "high")]),
    ("csp_wildcard_via_default_src",
     {"Content-Security-Policy": "default-src * 'unsafe-inline'"},
     [("CSP allows 'unsafe-inline' scripts", "medium"),
      ("CSP script source is wildcard (*)", "high")]),
    ("csp_wildcard_img_only",
     {"Content-Security-Policy": "img-src *"},
     [("CSP sets neither default-src nor script-src", "low")]),
    ("csp_strong_self",
     {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
     []),
    ("csp_frame_ancestors_only",
     {"Content-Security-Policy": "frame-ancestors 'none'"},
     [("CSP sets neither default-src nor script-src", "low")]),
    ("csp_all_three_weaknesses",
     {"Content-Security-Policy": "script-src * 'unsafe-inline' 'unsafe-eval'"},
     [("CSP allows 'unsafe-eval'", "medium"),
      ("CSP allows 'unsafe-inline' scripts", "medium"),
      ("CSP script source is wildcard (*)", "high")]),
    ("csp_case_insensitive",
     {"content-security-policy": "SCRIPT-SRC 'UNSAFE-INLINE'"},
     [("CSP allows 'unsafe-inline' scripts", "medium")]),
    ("csp_nonce_based_is_clean",
     {"Content-Security-Policy": "script-src 'nonce-abc123' 'strict-dynamic'"},
     []),
    ("hsts_one_day",
     {"Strict-Transport-Security": "max-age=86400"},
     [("HSTS max-age too short (86400s < 180 days)", "low"),
      ("HSTS missing includeSubDomains", "low")]),
    ("hsts_boundary_below_180d",
     {"Strict-Transport-Security": "max-age=15551999; includeSubDomains"},
     [("HSTS max-age too short (15551999s < 180 days)", "low")]),
    ("hsts_boundary_at_180d",
     {"Strict-Transport-Security": "max-age=15552000; includeSubDomains"},
     []),
    ("hsts_zero_disables",
     {"Strict-Transport-Security": "max-age=0; includeSubDomains"},
     [("HSTS max-age too short (0s < 180 days)", "low")]),
    ("hsts_strong",
     {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"},
     []),
    ("hsts_subdomains_case_variant",
     {"Strict-Transport-Security": "max-age=31536000; IncludeSubDomains"},
     []),
    ("hsts_no_max_age_no_finding",
     {"Strict-Transport-Security": "includeSubDomains"},
     []),
    ("xcto_sniff",
     {"X-Content-Type-Options": "sniff"},
     [("X-Content-Type-Options is not 'nosniff'", "low")]),
    ("xcto_nosniff_upper",
     {"X-Content-Type-Options": "NOSNIFF"},
     []),
    ("xcto_nosniff_padded",
     {"X-Content-Type-Options": "  nosniff  "},
     []),
    ("rp_unsafe_url",
     {"Referrer-Policy": "unsafe-url"},
     [("Referrer-Policy is unsafe-url", "low")]),
    ("rp_unsafe_url_case",
     {"Referrer-Policy": "Unsafe-URL"},
     [("Referrer-Policy is unsafe-url", "low")]),
    ("rp_no_referrer",
     {"Referrer-Policy": "no-referrer"},
     []),
    ("rp_strict_origin",
     {"Referrer-Policy": "strict-origin-when-cross-origin"},
     []),
    ("xfo_allow_from_ineffective",
     {"X-Frame-Options": "ALLOW-FROM https://example.com"},
     [("X-Frame-Options has an ineffective value", "low")]),
    ("xfo_deny_lower",
     {"X-Frame-Options": "deny"},
     []),
    ("xfo_sameorigin",
     {"X-Frame-Options": "SAMEORIGIN"},
     []),
    ("xfo_garbage",
     {"X-Frame-Options": "banana"},
     [("X-Frame-Options has an ineffective value", "low")]),
    ("all_strong_headers",
     {"Content-Security-Policy": "default-src 'self'",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer"},
     []),
    ("no_headers_no_value_findings",
     {},
     []),
]


class HeaderValuesTests(unittest.TestCase):
    def test_evidence_truncates_long_csp(self):
        csp = "script-src 'unsafe-inline' " + "x" * 400
        findings = check_header_values(URL, {"Content-Security-Policy": csp})
        self.assertEqual(len(findings), 1)
        self.assertLessEqual(len(findings[0]["evidence"]), len("Content-Security-Policy: ") + 160)

    def test_findings_carry_target_and_fix(self):
        findings = check_header_values(URL, {"Content-Security-Policy": "script-src *"})
        self.assertEqual(findings[0]["target"], URL)
        self.assertEqual(findings[0]["check"], "security-headers")
        self.assertIn("script-src", findings[0]["fix"])


def _hv_make(case):
    _name, headers, expected = case

    def test(self):
        self.assertEqual(title_sev(check_header_values(URL, headers)), sorted(expected))

    return test


_param(HeaderValuesTests, [(c[0], c) for c in HV_CASES], _hv_make)


# ---------------------------------------------------------------------------
# Security header presence
# ---------------------------------------------------------------------------

STRONG = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}

MISSING_CASES = [
    ("Content-Security-Policy", "high"),
    ("Strict-Transport-Security", "medium"),
    ("X-Content-Type-Options", "low"),
    ("X-Frame-Options", "medium"),
    ("Referrer-Policy", "low"),
    ("Permissions-Policy", "low"),
]


class SecurityHeadersTests(unittest.TestCase):
    def test_all_present_strong_is_silent(self):
        self.assertEqual(check_security_headers(URL, STRONG), [])

    def test_all_missing_six_findings(self):
        self.assertEqual(len(check_security_headers(URL, {})), 6)

    def test_only_csp_missing(self):
        headers = {k: v for k, v in STRONG.items() if k != "Content-Security-Policy"}
        findings = check_security_headers(URL, headers)
        self.assertEqual(titles(findings), ["Missing Content-Security-Policy header"])

    def test_header_name_case_insensitive(self):
        headers = {k.lower(): v for k, v in STRONG.items()}
        self.assertEqual(check_security_headers(URL, headers), [])

    def test_x_powered_by_disclosure(self):
        headers = dict(STRONG, **{"X-Powered-By": "Express"})
        findings = check_security_headers(URL, headers)
        self.assertEqual(title_sev(findings),
                         [("X-Powered-By header discloses stack", "low")])
        self.assertEqual(findings[0]["check"], "info-leak")
        self.assertEqual(findings[0]["evidence"], "Express")

    def test_x_powered_by_lowercase_key(self):
        headers = dict(STRONG, **{"x-powered-by": "PHP/8.1"})
        self.assertEqual(len(check_security_headers(URL, headers)), 1)

    def test_value_findings_included(self):
        headers = dict(STRONG, **{"Content-Security-Policy": "script-src *"})
        findings = check_security_headers(URL, headers)
        self.assertEqual(titles(findings), ["CSP script source is wildcard (*)"])

    def test_missing_fix_names_header(self):
        findings = check_security_headers(URL, {})
        for f in findings:
            self.assertIn(f["title"].replace("Missing ", "").replace(" header", ""), f["fix"])


def _missing_make(case):
    name, sev = case

    def test(self):
        findings = check_security_headers(URL, {})
        match = [f for f in findings if f["title"] == f"Missing {name} header"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["severity"], sev)
        self.assertEqual(match[0]["target"], URL)

    return test


_param(SecurityHeadersTests,
       [(f"missing_{n.lower().replace('-', '_')}", (n, s)) for n, s in MISSING_CASES],
       _missing_make)


# ---------------------------------------------------------------------------
# TLS observation evaluator
# ---------------------------------------------------------------------------

def _obs(**kw):
    base = {"host": "shop.example",
            "versions": {"TLSv1": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
            "days_to_expiry": 90, "not_after": "Jan  1 00:00:00 2027 GMT",
            "self_signed": False, "hostname_match": True, "negotiated": "TLSv1.3"}
    base.update(kw)
    return base


TLS_CASES = [
    ("modern_clean", _obs(), []),
    ("tls10_offered", _obs(versions={"TLSv1": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True}),
     [("Deprecated TLS version(s) offered: TLSv1", "medium")]),
    ("tls11_offered", _obs(versions={"TLSv1": False, "TLSv1.1": True, "TLSv1.2": True, "TLSv1.3": True}),
     [("Deprecated TLS version(s) offered: TLSv1.1", "medium")]),
    ("both_deprecated", _obs(versions={"TLSv1": True, "TLSv1.1": True, "TLSv1.2": True, "TLSv1.3": True}),
     [("Deprecated TLS version(s) offered: TLSv1, TLSv1.1", "medium")]),
    ("no_tls13", _obs(versions={"TLSv1": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": False}),
     [("TLS 1.3 not offered", "low")]),
    ("empty_versions_no_tls13_finding", _obs(versions={}), []),
    ("missing_versions_key", {k: v for k, v in _obs().items() if k != "versions"}, []),
    ("expired_yesterday", _obs(days_to_expiry=-1),
     [("TLS certificate EXPIRED 1 days ago", "critical")]),
    ("expired_30d", _obs(days_to_expiry=-30),
     [("TLS certificate EXPIRED 30 days ago", "critical")]),
    ("expires_today", _obs(days_to_expiry=0),
     [("TLS certificate expires in 0 days", "high")]),
    ("expires_20d_high", _obs(days_to_expiry=20),
     [("TLS certificate expires in 20 days", "high")]),
    ("expires_21d_medium", _obs(days_to_expiry=21),
     [("TLS certificate expires in 21 days (< 45-day window)", "medium")]),
    ("expires_44d_medium", _obs(days_to_expiry=44),
     [("TLS certificate expires in 44 days (< 45-day window)", "medium")]),
    ("expires_45d_clean", _obs(days_to_expiry=45), []),
    ("expiry_unknown", _obs(days_to_expiry=None), []),
    ("self_signed", _obs(self_signed=True),
     [("Self-signed TLS certificate in production path", "medium")]),
    ("hostname_mismatch", _obs(hostname_match=False),
     [("TLS certificate hostname mismatch", "high")]),
    ("hostname_unknown", _obs(hostname_match=None), []),
    ("worst_case_five_findings",
     _obs(versions={"TLSv1": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": False},
          days_to_expiry=-2, self_signed=True, hostname_match=False),
     [("Deprecated TLS version(s) offered: TLSv1", "medium"),
      ("Self-signed TLS certificate in production path", "medium"),
      ("TLS 1.3 not offered", "low"),
      ("TLS certificate EXPIRED 2 days ago", "critical"),
      ("TLS certificate hostname mismatch", "high")]),
]


class TlsEvaluatorTests(unittest.TestCase):
    def test_deprecated_evidence_shows_matrix(self):
        findings = evaluate_tls_observations(
            _obs(versions={"TLSv1": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True}))
        self.assertIn("TLSv1=offered", findings[0]["evidence"])
        self.assertIn("TLSv1.3=offered", findings[0]["evidence"])

    def test_expiry_evidence_is_not_after(self):
        findings = evaluate_tls_observations(_obs(days_to_expiry=5))
        self.assertEqual(findings[0]["evidence"], "Jan  1 00:00:00 2027 GMT")

    def test_target_is_host(self):
        findings = evaluate_tls_observations(_obs(self_signed=True))
        self.assertEqual(findings[0]["target"], "shop.example")
        self.assertEqual(findings[0]["check"], "tls")


def _tls_make(case):
    _name, obs, expected = case

    def test(self):
        self.assertEqual(title_sev(evaluate_tls_observations(obs)), sorted(expected))

    return test


_param(TlsEvaluatorTests, [(c[0], c) for c in TLS_CASES], _tls_make)


# ---------------------------------------------------------------------------
# Certificate name helpers
# ---------------------------------------------------------------------------

def _cert(sans=(), cn=None, issuer_cn=None):
    cert = {}
    if sans:
        cert["subjectAltName"] = tuple(sans)
    subject = ((("CN", cn),),) if cn else ()
    issuer = ((("CN", issuer_cn),),) if issuer_cn else ()
    cert["subject"] = subject
    cert["issuer"] = issuer
    return cert


class CertNameTests(unittest.TestCase):
    def test_cert_name_joins_rdns(self):
        cert = {"subject": ((("CN", "a.example"), ("O", "Acme")), (("C", "EG"),))}
        self.assertEqual(_cert_name(cert, "subject"), "CN=a.example, O=Acme, C=EG")

    def test_cert_name_missing_field(self):
        self.assertEqual(_cert_name({}, "issuer"), "")

    def test_san_exact_match(self):
        self.assertTrue(_hostname_matches(_cert(sans=[("DNS", "shop.example")]), "shop.example"))

    def test_san_wildcard_one_label(self):
        self.assertTrue(_hostname_matches(_cert(sans=[("DNS", "*.example.com")]), "a.example.com"))

    def test_san_wildcard_rejects_deep_subdomain(self):
        self.assertFalse(_hostname_matches(_cert(sans=[("DNS", "*.example.com")]), "a.b.example.com"))

    def test_san_wildcard_rejects_apex(self):
        self.assertFalse(_hostname_matches(_cert(sans=[("DNS", "*.example.com")]), "example.com"))

    def test_cn_fallback_without_san(self):
        self.assertTrue(_hostname_matches(_cert(cn="shop.example"), "shop.example"))

    def test_no_names_returns_none(self):
        self.assertIsNone(_hostname_matches(_cert(), "shop.example"))

    def test_ip_only_san_ignores_cn(self):
        # SAN present (IP only): CN is ignored, the IP SAN decides.
        cert = _cert(sans=[("IP Address", "127.0.0.1")], cn="shop.example")
        self.assertFalse(_hostname_matches(cert, "shop.example"))
        self.assertTrue(_hostname_matches(cert, "127.0.0.1"))

    def test_mismatch_returns_false(self):
        self.assertFalse(_hostname_matches(_cert(sans=[("DNS", "other.example")]), "shop.example"))


# ---------------------------------------------------------------------------
# security.txt
# ---------------------------------------------------------------------------

BASE = "http://target.example"
COMPLETE_TXT = ("Contact: mailto:security@example.com\n"
                "Expires: 2999-12-31T23:59:59.000Z\n"
                "Preferred-Languages: en\n")


class SecurityTxtParseTests(unittest.TestCase):
    def test_parses_known_fields(self):
        fields = parse_security_txt(COMPLETE_TXT)
        self.assertEqual(fields["contact"], ["mailto:security@example.com"])
        self.assertEqual(fields["preferred-languages"], ["en"])

    def test_comments_and_unknown_fields_ignored(self):
        fields = parse_security_txt("# hello\nFoo: bar\nContact: mailto:a@b.c\n")
        self.assertEqual(fields, {"contact": ["mailto:a@b.c"]})

    def test_keys_case_insensitive(self):
        self.assertIn("contact", parse_security_txt("CONTACT: mailto:a@b.c\n"))

    def test_repeated_field_collects_values(self):
        fields = parse_security_txt("Contact: mailto:a@b.c\nContact: https://example.com/report\n")
        self.assertEqual(len(fields["contact"]), 2)

    def test_line_without_colon_ignored(self):
        self.assertEqual(parse_security_txt("just some words\n"), {})

    def test_empty_body(self):
        self.assertEqual(parse_security_txt(""), {})
        self.assertEqual(parse_security_txt(None), {})

    def test_value_with_colons_kept_whole(self):
        fields = parse_security_txt("Canonical: https://example.com/.well-known/security.txt\n")
        self.assertEqual(fields["canonical"], ["https://example.com/.well-known/security.txt"])


STXT_CASES = [
    ("not_found", 404, "", [("No security.txt disclosure contact", "low")]),
    ("server_error", 500, "", [("security.txt posture inconclusive", "info")]),
    ("complete", 200, COMPLETE_TXT, []),
    ("no_contact", 200, "Expires: 2999-01-01T00:00:00Z\n",
     [("security.txt present but has no Contact field", "medium")]),
    ("no_expires", 200, "Contact: mailto:a@b.c\n",
     [("security.txt missing Expires field", "low")]),
    ("expired", 200, "Contact: mailto:a@b.c\nExpires: 2020-01-01T00:00:00Z\n",
     [("security.txt Expires date has passed", "medium")]),
    ("expires_date_only_future", 200, "Contact: mailto:a@b.c\nExpires: 2999-01-01\n", []),
    ("expires_fractional_z", 200, "Contact: mailto:a@b.c\nExpires: 2999-01-01T00:00:00.000Z\n", []),
    ("expires_unparseable_no_finding", 200, "Contact: mailto:a@b.c\nExpires: soon\n", []),
    ("neither_contact_nor_expires", 200, "Preferred-Languages: en\n",
     [("security.txt missing Expires field", "low"),
      ("security.txt present but has no Contact field", "medium")]),
    ("empty_200_body", 200, "",
     [("security.txt missing Expires field", "low"),
      ("security.txt present but has no Contact field", "medium")]),
]


class SecurityTxtEvalTests(unittest.TestCase):
    def test_missing_file_target_is_base(self):
        findings = evaluate_security_txt(BASE, 404, "")
        self.assertEqual(findings[0]["target"], BASE)
        self.assertIn("HTTP 404", findings[0]["evidence"])

    def test_incomplete_file_target_is_well_known(self):
        findings = evaluate_security_txt(BASE, 200, "Expires: 2999-01-01\n")
        self.assertEqual(findings[0]["target"], BASE + "/.well-known/security.txt")

    def test_expired_evidence_quotes_expires(self):
        findings = evaluate_security_txt(BASE, 200, "Contact: mailto:a@b.c\nExpires: 2020-01-01\n")
        self.assertIn("Expires: 2020-01-01", findings[0]["evidence"])


def _stxt_make(case):
    _name, status, body, expected = case

    def test(self):
        self.assertEqual(title_sev(evaluate_security_txt(BASE, status, body)), sorted(expected))

    return test


_param(SecurityTxtEvalTests, [(c[0], c) for c in STXT_CASES], _stxt_make)


# ---------------------------------------------------------------------------
# Monitoring / robots / OpenAPI / error-body evaluators
# ---------------------------------------------------------------------------

PROM = "# HELP http_requests_total Total\nhttp_requests_total 42\n"

MON_CASES = [
    ("no_correlation_no_metrics", {}, 404, "",
     [("Responses carry no request-correlation id", "low")]),
    ("metrics_prometheus", {"X-Request-Id": "r1"}, 200, PROM,
     [("Monitoring metrics exposed unauthenticated (/metrics)", "medium")]),
    ("metrics_process_series", {"X-Request-Id": "r1"}, 200, "process_resident_memory_bytes 1\n",
     [("Monitoring metrics exposed unauthenticated (/metrics)", "medium")]),
    ("metrics_help_only", {"X-Request-Id": "r1"}, 200, "# HELP up Up\n",
     [("Monitoring metrics exposed unauthenticated (/metrics)", "medium")]),
    ("metrics_generic_body", {"X-Request-Id": "r1"}, 200, "hello world", []),
    ("metrics_requires_auth", {"X-Request-Id": "r1"}, 401, PROM, []),
    ("metrics_empty_body", {"X-Request-Id": "r1"}, 200, "", []),
    ("both_problems", {}, 200, PROM,
     [("Monitoring metrics exposed unauthenticated (/metrics)", "medium"),
      ("Responses carry no request-correlation id", "low")]),
    ("correlation_key_case_insensitive", {"x-request-id": "r1"}, 404, "", []),
    ("headers_none", None, 404, "",
     [("Responses carry no request-correlation id", "low")]),
]


class MonitoringTests(unittest.TestCase):
    def test_metrics_target_suffix(self):
        findings = evaluate_monitoring(URL, {"X-Request-Id": "r"}, 200, PROM)
        self.assertEqual(findings[0]["target"], URL.rstrip("/") + "/metrics")


def _mon_make(case):
    _name, headers, status, body, expected = case

    def test(self):
        self.assertEqual(title_sev(evaluate_monitoring(URL, headers, status, body)),
                         sorted(expected))

    return test


_param(MonitoringTests, [(c[0], c) for c in MON_CASES], _mon_make)


def _corr_make(header):
    def test(self):
        self.assertEqual(evaluate_monitoring(URL, {header: "abc"}, 404, ""), [])

    return test


_param(MonitoringTests,
       [(f"correlation_{h.replace('-', '_')}", h) for h in tools.CORRELATION_HEADERS],
       _corr_make)


ROBOTS_HINT_CASES = ["admin", "backup", "internal", ".env", "config", "private",
                     "secret", "staging", "debug", ".git"]


class RobotsTests(unittest.TestCase):
    def test_not_found_silent(self):
        self.assertEqual(evaluate_robots(BASE, 404, "Disallow: /admin\n"), [])

    def test_empty_body_silent(self):
        self.assertEqual(evaluate_robots(BASE, 200, ""), [])

    def test_benign_disallow_silent(self):
        self.assertEqual(evaluate_robots(BASE, 200, "User-agent: *\nDisallow: /search\n"), [])

    def test_allow_line_not_counted(self):
        self.assertEqual(evaluate_robots(BASE, 200, "Allow: /admin\n"), [])

    def test_comment_line_not_counted(self):
        self.assertEqual(evaluate_robots(BASE, 200, "# Disallow: /admin\n"), [])

    def test_case_insensitive_disallow(self):
        findings = evaluate_robots(BASE, 200, "DISALLOW: /Admin/\n")
        self.assertEqual(titles(findings), ["robots.txt advertises sensitive paths"])

    def test_evidence_caps_at_six_paths(self):
        body = "\n".join(f"Disallow: /{h}/" for h in ROBOTS_HINT_CASES[:7])
        findings = evaluate_robots(BASE, 200, body)
        self.assertIn("/admin/", findings[0]["evidence"])
        self.assertIn("/private/", findings[0]["evidence"])
        self.assertNotIn("/secret/", findings[0]["evidence"])


def _robots_make(hint):
    def test(self):
        findings = evaluate_robots(BASE, 200, f"User-agent: *\nDisallow: /{hint}/\n")
        self.assertEqual(title_sev(findings),
                         [("robots.txt advertises sensitive paths", "low")])
        self.assertIn(f"/{hint}/", findings[0]["evidence"])

    return test


_param(RobotsTests, [(f"hint_{h.strip('.').replace('-', '_')}", h) for h in ROBOTS_HINT_CASES],
       _robots_make)


OPENAPI_CASES = [
    ("not_found", 404, "{}", []),
    ("invalid_json", 200, "not json", []),
    ("json_list", 200, "[1,2]", []),
    ("no_paths_key", 200, json.dumps({"openapi": "3.0.0", "info": {}}), []),
    ("paths_without_version_key", 200, json.dumps({"paths": {"/a": {}}}), []),
    ("public_paths_medium", 200,
     json.dumps({"openapi": "3.0.0", "paths": {"/orders": {}, "/items": {}}}),
     [("OpenAPI schema publicly served (full API map disclosed)", "medium")]),
    ("admin_path_high", 200,
     json.dumps({"openapi": "3.0.0", "paths": {"/orders": {}, "/admin/users": {}}}),
     [("OpenAPI schema publicly served (full API map disclosed)", "high")]),
    ("internal_path_high", 200,
     json.dumps({"swagger": "2.0", "paths": {"/internal/metrics": {}}}),
     [("OpenAPI schema publicly served (full API map disclosed)", "high")]),
    ("empty_paths_medium", 200, json.dumps({"openapi": "3.0.0", "paths": {}}),
     [("OpenAPI schema publicly served (full API map disclosed)", "medium")]),
    ("empty_body", 200, "", []),
]


class OpenApiTests(unittest.TestCase):
    def test_evidence_counts_paths_and_names_admin(self):
        body = json.dumps({"openapi": "3.0.0",
                           "paths": {"/a": {}, "/admin/x": {}, "/b": {}}})
        findings = evaluate_openapi(BASE, "/openapi.json", 200, body)
        self.assertIn("3 paths", findings[0]["evidence"])
        self.assertIn("/admin/x", findings[0]["evidence"])
        self.assertEqual(findings[0]["target"], BASE + "/openapi.json")


def _openapi_make(case):
    _name, status, body, expected = case

    def test(self):
        self.assertEqual(title_sev(evaluate_openapi(BASE, "/openapi.json", status, body)),
                         sorted(expected))

    return test


_param(OpenApiTests, [(c[0], c) for c in OPENAPI_CASES], _openapi_make)


ERROR_CASES = [
    ("traceback_500", 500, "Traceback (most recent call last):\n  File x", True),
    ("stack_trace_503", 503, "java.lang.Exception\nstack trace follows", True),
    ("sql_syntax_500", 500, "You have an error in your SQL syntax", True),
    ("ora_500", 500, "ORA-00942: table or view does not exist", True),
    ("generic_500", 500, "Internal Server Error", False),
    ("traceback_200", 200, "Traceback (most recent call last):", False),
    ("traceback_404", 404, "Traceback (most recent call last):", False),
    ("empty_500", 500, "", False),
    ("none_body_500", 500, None, False),
]


class ErrorBodyTests(unittest.TestCase):
    def test_evidence_caps_at_three_signatures(self):
        body = "traceback (most recent call last) stack trace sql syntax ora- pg_query"
        findings = evaluate_error_body(BASE, 500, body)
        evidence = findings[0]["evidence"]
        self.assertIn("traceback (most recent call last)", evidence)
        self.assertNotIn("pg_query", evidence)


def _error_make(case):
    _name, status, body, fires = case

    def test(self):
        findings = evaluate_error_body(BASE, status, body)
        if fires:
            self.assertEqual(title_sev(findings),
                             [("Verbose error page discloses stack trace / internals", "medium")])
        else:
            self.assertEqual(findings, [])

    return test


_param(ErrorBodyTests, [(c[0], c) for c in ERROR_CASES], _error_make)


class ScriptSrcTests(unittest.TestCase):
    def test_extracts_double_and_single_quotes(self):
        html = "<script src=\"/a.js\"></script><script src='/b.js'></script>"
        self.assertEqual(extract_script_srcs(html), ["/a.js", "/b.js"])

    def test_ignores_inline_scripts(self):
        self.assertEqual(extract_script_srcs("<script>var x=1;</script>"), [])

    def test_case_insensitive_tag(self):
        self.assertEqual(extract_script_srcs("<SCRIPT SRC=\"/c.js\"></SCRIPT>"), ["/c.js"])

    def test_empty_html(self):
        self.assertEqual(extract_script_srcs(""), [])
        self.assertEqual(extract_script_srcs(None), [])


# ---------------------------------------------------------------------------
# Cookies + cache headers
# ---------------------------------------------------------------------------

class CookieTests(unittest.TestCase):
    def test_no_cookie_silent(self):
        self.assertEqual(check_cookies("https://x.example/", {}), [])

    def test_https_missing_all_flags(self):
        findings = check_cookies("https://x.example/", {"Set-Cookie": "session=abc; Path=/"})
        self.assertEqual(title_sev(findings), [
            ("Cookie 'session' missing HttpOnly flag", "medium"),
            ("Cookie 'session' missing SameSite attribute", "low"),
            ("Cookie 'session' missing Secure flag", "medium")])

    def test_http_skips_secure_requirement(self):
        findings = check_cookies("http://x.example/", {"Set-Cookie": "session=abc; Path=/"})
        self.assertEqual(title_sev(findings), [
            ("Cookie 'session' missing HttpOnly flag", "medium"),
            ("Cookie 'session' missing SameSite attribute", "low")])

    def test_full_flags_silent(self):
        headers = {"Set-Cookie": "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"}
        self.assertEqual(check_cookies("https://x.example/", headers), [])

    def test_flags_case_insensitive(self):
        headers = {"Set-Cookie": "session=abc; secure; httponly; samesite=strict"}
        self.assertEqual(check_cookies("https://x.example/", headers), [])

    def test_cookie_name_in_title(self):
        findings = check_cookies("http://x.example/", {"Set-Cookie": "sessionid=xyz; Path=/"})
        self.assertTrue(all("'sessionid'" in f["title"] for f in findings))

    def test_lowercase_header_key(self):
        findings = check_cookies("http://x.example/", {"set-cookie": "sid=1; Path=/"})
        self.assertEqual(len(findings), 2)

    def test_samesite_none_without_secure(self):
        headers = {"Set-Cookie": "session=abc; SameSite=None; HttpOnly"}
        findings = check_cookies("https://x.example/", headers)
        self.assertEqual(titles(findings), ["Cookie 'session' missing Secure flag"])

    def test_bug_second_cookie_flags_mask_first_cookie(self):
        # BUG: _headers_dict joins duplicate Set-Cookie headers, but
        # check_cookies tests flag substrings over the WHOLE joined string
        # and only names the first cookie. A session cookie without Secure
        # is masked by any later cookie that has it. Correct behavior:
        # evaluate flags per cookie and fire for the session cookie.
        joined = "session=abc; Path=/, prefs=dark; Secure; HttpOnly; SameSite=Lax"
        findings = check_cookies("https://x.example/", {"Set-Cookie": joined})
        self.assertIn("Cookie 'session' missing Secure flag", titles(findings))


class CacheHeaderTests(unittest.TestCase):
    def test_public_with_cookie_fires(self):
        headers = {"Set-Cookie": "session=1", "Cache-Control": "public, max-age=3600"}
        self.assertEqual(title_sev(check_cache_headers(URL, headers)),
                         [("Response sets cookies and is shared-cacheable", "medium")])

    def test_max_age_with_cookie_fires(self):
        headers = {"Set-Cookie": "session=1", "Cache-Control": "max-age=60"}
        self.assertEqual(len(check_cache_headers(URL, headers)), 1)

    def test_private_no_store_silent(self):
        headers = {"Set-Cookie": "s=1", "Cache-Control": "private, no-store"}
        self.assertEqual(check_cache_headers(URL, headers), [])

    def test_public_without_cookie_silent(self):
        self.assertEqual(check_cache_headers(URL, {"Cache-Control": "public"}), [])

    def test_no_headers_silent(self):
        self.assertEqual(check_cache_headers(URL, {}), [])

    def test_bug_cache_control_token_case(self):
        # BUG: Cache-Control directives are case-insensitive (RFC 9111),
        # but check_cache_headers matches "public"/"max-age" against the
        # raw value. "Public" alone is missed. Correct: lowercase first.
        headers = {"Set-Cookie": "session=1", "Cache-Control": "Public"}
        self.assertEqual(len(check_cache_headers(URL, headers)), 1)


# ---------------------------------------------------------------------------
# Dependency manifest parsers
# ---------------------------------------------------------------------------

class PackageJsonTests(unittest.TestCase):
    def test_dependencies_and_dev_dependencies(self):
        text = json.dumps({"dependencies": {"lodash": "4.17.20"},
                           "devDependencies": {"jest": "29.0.0"}})
        self.assertEqual(parse_package_json(text),
                         [("lodash", "4.17.20", "npm"), ("jest", "29.0.0", "npm")])

    def test_range_prefixes_stripped(self):
        text = json.dumps({"dependencies": {"a": "^1.2.3", "b": "~2.0.0",
                                            "c": ">=3.0.0", "d": " 4.0.0"}})
        self.assertEqual(parse_package_json(text),
                         [("a", "1.2.3", "npm"), ("b", "2.0.0", "npm"),
                          ("c", "3.0.0", "npm"), ("d", "4.0.0", "npm")])

    def test_invalid_json_returns_empty(self):
        self.assertEqual(parse_package_json("{not json"), [])

    def test_missing_sections_returns_empty(self):
        self.assertEqual(parse_package_json(json.dumps({"name": "x"})), [])

    def test_non_string_version_stringified(self):
        text = json.dumps({"dependencies": {"a": 123}})
        self.assertEqual(parse_package_json(text), [("a", "123", "npm")])

    def test_latest_kept_verbatim(self):
        text = json.dumps({"dependencies": {"a": "latest"}})
        self.assertEqual(parse_package_json(text), [("a", "latest", "npm")])


class RequirementsTests(unittest.TestCase):
    def test_pinned_lines(self):
        text = "requests==2.32.3\nuvicorn==0.30.6\n"
        self.assertEqual(parse_requirements(text),
                         [("requests", "2.32.3", "PyPI"), ("uvicorn", "0.30.6", "PyPI")])

    def test_comments_and_blanks_skipped(self):
        self.assertEqual(parse_requirements("# hi\n\nrequests==2.0\n"),
                         [("requests", "2.0", "PyPI")])

    def test_unpinned_ranges_skipped(self):
        self.assertEqual(parse_requirements("flask>=3.0\ndjango~=4.2\n"), [])

    def test_spaces_around_pin(self):
        self.assertEqual(parse_requirements("requests == 2.32.3\n"),
                         [("requests", "2.32.3", "PyPI")])

    def test_name_punctuation(self):
        text = "my-pkg.name_1==1.0+local\n"
        self.assertEqual(parse_requirements(text), [("my-pkg.name_1", "1.0+local", "PyPI")])

    def test_trailing_comment_still_parses(self):
        self.assertEqual(parse_requirements("requests==2.32.3  # pinned\n"),
                         [("requests", "2.32.3", "PyPI")])

    def test_environment_marker_still_parses(self):
        text = "requests==2.32.3; python_version < '3.12'\n"
        self.assertEqual(parse_requirements(text), [("requests", "2.32.3", "PyPI")])

    def test_include_directive_skipped(self):
        self.assertEqual(parse_requirements("-r other.txt\n"), [])

    def test_bug_extras_pin_dropped(self):
        # BUG: parse_requirements' name pattern excludes the [extras]
        # bracket, so a pinned dependency with extras is silently dropped
        # from the OSV scan. Correct: parse ("requests", "2.32.3").
        self.assertEqual(parse_requirements("requests[security]==2.32.3\n"),
                         [("requests", "2.32.3", "PyPI")])


# ---------------------------------------------------------------------------
# Transport units: headers dict, cookie helpers, b64, replay, evidence cap
# ---------------------------------------------------------------------------

class _FakeMsg:
    def __init__(self, pairs):
        self._pairs = pairs

    def items(self):
        return list(self._pairs)


class TransportUnitTests(unittest.TestCase):
    def tearDown(self):
        tools.clear_replay()
        tools.set_seed(None)
        tools.stop_evidence_recording()

    def test_headers_dict_none(self):
        self.assertEqual(_headers_dict(None), {})

    def test_headers_dict_passthrough(self):
        msg = _FakeMsg([("Content-Type", "text/html"), ("X-A", "1")])
        self.assertEqual(_headers_dict(msg), {"Content-Type": "text/html", "X-A": "1"})

    def test_headers_dict_joins_set_cookie(self):
        msg = _FakeMsg([("Set-Cookie", "a=1; Path=/"), ("set-cookie", "b=2; Path=/")])
        self.assertEqual(_headers_dict(msg), {"Set-Cookie": "a=1; Path=/, b=2; Path=/"})

    def test_cookie_value_found(self):
        headers = {"Set-Cookie": "session=abc123; Path=/, user=alice; Path=/"}
        self.assertEqual(_cookie_value(headers, "session"), "abc123")
        self.assertEqual(_cookie_value(headers, "user"), "alice")

    def test_cookie_value_missing(self):
        self.assertIsNone(_cookie_value({"Set-Cookie": "a=1"}, "session"))
        self.assertIsNone(_cookie_value({}, "session"))

    def test_session_cookie_variants(self):
        self.assertEqual(_session_cookie({"Set-Cookie": "session=xyz; Path=/"}), "xyz")
        self.assertEqual(_session_cookie({"Set-Cookie": "sid=xyz; Path=/"}), "xyz")
        self.assertEqual(_session_cookie({"Set-Cookie": "auth_token=xyz; Path=/"}), "xyz")

    def test_session_cookie_absent(self):
        self.assertIsNone(_session_cookie({"Set-Cookie": "prefs=dark; Path=/"}))
        self.assertIsNone(_session_cookie({}))

    def test_b64url_roundtrip_no_padding(self):
        encoded = _b64url({"alg": "none", "role": "admin"})
        self.assertNotIn("=", encoded)
        decoded = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        self.assertEqual(decoded, {"alg": "none", "role": "admin"})

    def test_replay_returns_recorded_response(self):
        tools.set_replay([{"method": "GET", "url": "http://r.example/",
                           "request_headers": {}, "request_body": "",
                           "status": 200, "response_headers": {"X-A": "1"},
                           "response_body": "hello"}])
        self.assertEqual(tools.http_get("http://r.example/"), (200, {"X-A": "1"}, "hello"))
        self.assertEqual(tools.replay_misses(), [])

    def test_replay_queue_consumes_in_order(self):
        rec = {"method": "GET", "url": "http://r.example/x", "request_headers": {},
               "request_body": "", "status": 200, "response_headers": {}}
        tools.set_replay([dict(rec, response_body="first"), dict(rec, response_body="second")])
        self.assertEqual(tools.http_get("http://r.example/x")[2], "first")
        self.assertEqual(tools.http_get("http://r.example/x")[2], "second")

    def test_replay_miss_is_counted_not_hidden(self):
        tools.set_replay([])
        status, _h, body = tools.http_get("http://r.example/missing")
        self.assertEqual((status, body), (0, "replay-miss"))
        self.assertEqual(tools.replay_misses(),
                         [{"method": "GET", "url": "http://r.example/missing"}])

    def test_replay_key_ignores_user_agent(self):
        tools.set_replay([{"method": "GET", "url": "http://r.example/",
                           "request_headers": {"User-Agent": "SomethingElse/9"},
                           "request_body": "", "status": 200,
                           "response_headers": {}, "response_body": "ok"}])
        self.assertEqual(tools.http_get("http://r.example/")[2], "ok")

    def test_replay_post_body_keys_differ(self):
        tools.set_replay([{"method": "POST", "url": "http://r.example/api",
                           "request_headers": {"Content-Type": "application/json"},
                           "request_body": '{"a": 1}', "status": 200,
                           "response_headers": {}, "response_body": "one"}])
        hit = tools.http_send("http://r.example/api", data='{"a": 1}',
                              headers={"Content-Type": "application/json"})
        self.assertEqual(hit[2], "one")
        miss = tools.http_send("http://r.example/api", data='{"a": 2}',
                               headers={"Content-Type": "application/json"})
        self.assertEqual(miss[2], "replay-miss")

    def test_clear_replay_disables_transport(self):
        tools.set_replay([])
        tools.clear_replay()
        self.assertIsNone(tools._REPLAY)

    def test_evidence_stop_without_start(self):
        self.assertEqual(tools.stop_evidence_recording(), [])

    def test_evidence_record_cap(self):
        tools.start_evidence_recording()
        tools._record("GET", "http://r.example/", {}, "", 200, {}, "x" * 20000)
        records = tools.stop_evidence_recording()
        self.assertEqual(len(records), 1)
        self.assertEqual(len(records[0]["response_body"]), tools.EVIDENCE_BODY_CAP)
        self.assertTrue(records[0]["response_body_truncated"])

    def test_evidence_record_bytes_body_decoded(self):
        tools.start_evidence_recording()
        tools._record("POST", "http://r.example/", {}, b"payload", 200, {}, "ok")
        records = tools.stop_evidence_recording()
        self.assertEqual(records[0]["request_body"], "payload")
        self.assertFalse(records[0]["request_body_truncated"])

    def test_evidence_recording_is_opt_in(self):
        tools.stop_evidence_recording()
        tools._record("GET", "http://r.example/", {}, "", 200, {}, "ok")
        self.assertEqual(tools.stop_evidence_recording(), [])


if __name__ == "__main__":
    unittest.main()
