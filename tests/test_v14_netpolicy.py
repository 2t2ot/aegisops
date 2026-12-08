"""AegisOps v14 tests (PR-2): SSRF/network destination policy.

Unit tests drive aegisops.netpolicy directly with injected resolvers;
integration tests drive the real transport (aegisops.tools) against
loopback lab servers, proving the policy is wired into every request
and every redirect hop.
"""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import netpolicy, tools

NP = netpolicy.NetPolicy
PUBLIC = "93.184.216.34"


def resolver_map(mapping):
    def resolve(host, port):
        return mapping[host]
    return resolve


class CanonicalizeTests(unittest.TestCase):
    def test_credentials_in_url_rejected(self):
        for url in ("http://user@example.com/", "http://user:pass@example.com/",
                    "http://expected.example@evil.example/"):
            with self.assertRaises(netpolicy.NetPolicyError, msg=url):
                netpolicy.canonicalize_url(url)

    def test_scheme_allowlist(self):
        for url in ("ftp://example.com/", "file:///etc/passwd",
                    "gopher://example.com/", "example.com/no-scheme"):
            with self.assertRaises(netpolicy.NetPolicyError, msg=url):
                netpolicy.canonicalize_url(url)

    def test_backslash_and_whitespace_rejected(self):
        for url in ("http://example.com\\@evil.example/", "http://exam ple.com/",
                    "http://example.com/\x01"):
            with self.assertRaises(netpolicy.NetPolicyError, msg=repr(url)):
                netpolicy.canonicalize_url(url)

    def test_trailing_dot_and_case_normalized(self):
        c = netpolicy.canonicalize_url("HTTP://Example.COM./Path?q=1#frag")
        self.assertEqual(c.host, "example.com")
        self.assertEqual(c.url, "http://example.com/Path?q=1")

    def test_idna_punycode(self):
        c = netpolicy.canonicalize_url("http://münchen.example/")
        self.assertEqual(c.host, "xn--mnchen-3ya.example")

    def test_default_port_elided_custom_kept(self):
        self.assertEqual(netpolicy.canonicalize_url("http://example.com:80/").url,
                         "http://example.com/")
        self.assertEqual(netpolicy.canonicalize_url("https://example.com:8443/").port,
                         8443)

    def test_invalid_port_rejected(self):
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.canonicalize_url("http://example.com:99999/")


class ObfuscatedIpTests(unittest.TestCase):
    def test_loopback_obfuscations_blocked(self):
        for host in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1",
                     "0x7f.1", "127.0.0.1."):
            with self.assertRaises(netpolicy.NetPolicyError, msg=host) as cm:
                netpolicy.validate_url(f"http://{host}/")
            self.assertIn("loopback", str(cm.exception), host)

    def test_ambiguous_and_invalid_ip_forms_rejected(self):
        for host in ("08.0.0.1", "999.1.1.1", "1.2.3.4.5", "4294967296"):
            with self.assertRaises(netpolicy.NetPolicyError, msg=host) as cm:
                netpolicy.validate_url(f"http://{host}/")
            self.assertEqual(cm.exception.kind, "invalid", host)

    def test_obfuscated_public_ip_canonicalized(self):
        dest = netpolicy.validate_url("http://0x5db8d822/")
        self.assertEqual(str(dest.pinned_ip), PUBLIC)
        self.assertEqual(dest.url, f"http://{PUBLIC}/")


class DestinationTests(unittest.TestCase):
    def assertBlocked(self, url, category, policy=None):
        with self.assertRaises(netpolicy.NetPolicyError, msg=url) as cm:
            netpolicy.validate_url(url, policy or NP())
        self.assertIn(category, str(cm.exception), url)

    def test_metadata_blocked(self):
        self.assertBlocked("http://169.254.169.254/latest/meta-data/", "metadata")
        self.assertBlocked("http://[fd00:ec2::254]/", "metadata")
        self.assertBlocked("http://100.100.100.200/", "metadata")

    def test_metadata_hostname_blocked_even_if_dns_lies(self):
        with self.assertRaises(netpolicy.NetPolicyError) as cm:
            netpolicy.validate_url("http://metadata.google.internal/",
                                   resolver=lambda h, p: [PUBLIC])
        self.assertIn("metadata", str(cm.exception))

    def test_private_and_special_blocked(self):
        self.assertBlocked("http://10.0.0.1/", "private")
        self.assertBlocked("http://172.16.0.1/", "private")
        self.assertBlocked("http://192.168.1.1/", "private")
        self.assertBlocked("http://[fd00::1]/", "private")
        self.assertBlocked("http://[fe80::1]/", "link_local")
        self.assertBlocked("http://169.254.1.1/", "link_local")
        self.assertBlocked("http://100.64.0.1/", "cgnat")
        self.assertBlocked("http://224.0.0.1/", "multicast")
        self.assertBlocked("http://0.0.0.0/", "unspecified")
        self.assertBlocked("http://192.0.2.1/", "non_global")
        self.assertBlocked("http://[::1]/", "loopback")
        self.assertBlocked("http://[::]/", "unspecified")

    def test_ipv4_mapped_ipv6_judged_by_embedded(self):
        self.assertBlocked("http://[::ffff:127.0.0.1]/", "loopback")
        self.assertBlocked("http://[::ffff:169.254.169.254]/", "metadata")
        dest = netpolicy.validate_url(f"http://[::ffff:{PUBLIC}]/")
        self.assertEqual(netpolicy.classify_ip(dest.pinned_ip), "public")

    def test_localhost_names_are_loopback(self):
        self.assertBlocked("http://localhost:8765/", "loopback")
        self.assertBlocked("http://app.localhost/", "loopback")


class DnsTests(unittest.TestCase):
    def test_public_answer_allowed_and_pinned(self):
        dest = netpolicy.validate_url("https://public.example/",
                                      resolver=lambda h, p: [PUBLIC])
        self.assertEqual(str(dest.pinned_ip), PUBLIC)
        self.assertEqual(dest.port, 443)

    def test_private_answer_blocked(self):
        with self.assertRaises(netpolicy.NetPolicyError) as cm:
            netpolicy.validate_url("http://rebind.example/",
                                   resolver=lambda h, p: ["10.0.0.5"])
        self.assertIn("private", str(cm.exception))

    def test_mixed_answer_poisoned_by_one_private(self):
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.validate_url("http://rebind.example/",
                                   resolver=lambda h, p: [PUBLIC, "127.0.0.1"])

    def test_resolution_failure_is_resolution_kind(self):
        def boom(host, port):
            raise OSError("no such host")
        with self.assertRaises(netpolicy.NetPolicyError) as cm:
            netpolicy.validate_url("http://missing.example/", resolver=boom)
        self.assertEqual(cm.exception.kind, "resolution")


class AllowlistTests(unittest.TestCase):
    def test_domain_allowlist(self):
        policy = NP(authorized_domains=["*.example.com", "exact.test"])
        r = lambda h, p: [PUBLIC]
        netpolicy.validate_url("http://example.com/", policy, r)
        netpolicy.validate_url("http://a.example.com/", policy, r)
        netpolicy.validate_url("http://exact.test/", policy, r)
        for url in ("http://other.com/", "http://sub.exact.test/",
                    "http://example.com.evil.com/"):
            with self.assertRaises(netpolicy.NetPolicyError, msg=url):
                netpolicy.validate_url(url, policy, r)

    def test_allowlisted_domain_resolving_private_still_blocked(self):
        policy = NP(authorized_domains=["example.com"])
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.validate_url("http://example.com/", policy,
                                   lambda h, p: ["192.168.0.9"])

    def test_port_allowlist(self):
        policy = NP(allowed_ports=[443])
        r = lambda h, p: [PUBLIC]
        netpolicy.validate_url("https://example.com/", policy, r)
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.validate_url("https://example.com:8443/", policy, r)

    def test_from_context_duck_typed(self):
        class Ctx:
            authorized_domains = ["example.com"]
            allowed_ports = [443, 8443]
            allowed_subdomains = True
            allow_loopback_lab = False
            allow_private_lab = False
        policy = NP.from_context(Ctx())
        r = lambda h, p: [PUBLIC]
        netpolicy.validate_url("https://a.example.com:8443/", policy, r)
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.validate_url("https://other.com/", policy, r)
        dict_policy = NP.from_context({"authorized_domains": ["x.test"]})
        self.assertTrue(dict_policy.domain_allowed("x.test"))
        self.assertFalse(dict_policy.domain_allowed("y.test"))


class LabFlagTests(unittest.TestCase):
    def test_loopback_lab_flag_lifts_only_loopback(self):
        policy = NP(allow_loopback_lab=True)
        netpolicy.validate_url("http://127.0.0.1:8765/", policy)
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.validate_url("http://10.0.0.1/", policy)

    def test_private_lab_flag_lifts_private_not_metadata(self):
        policy = NP(allow_private_lab=True)
        netpolicy.validate_url("http://10.0.0.1/", policy)
        netpolicy.validate_url("http://[fe80::1]/", policy)
        for url in ("http://169.254.169.254/", "http://224.0.0.1/",
                    "http://0.0.0.0/"):
            with self.assertRaises(netpolicy.NetPolicyError, msg=url):
                netpolicy.validate_url(url, policy)


class RedirectValidationTests(unittest.TestCase):
    def test_public_to_private_redirect_blocked(self):
        r = resolver_map({"public.example": [PUBLIC]})
        with self.assertRaises(netpolicy.NetPolicyError):
            netpolicy.validate_redirect("http://public.example/",
                                        "http://127.0.0.1/admin", NP(), r)

    def test_relative_redirect_revalidated_and_allowed(self):
        r = resolver_map({"public.example": [PUBLIC]})
        dest = netpolicy.validate_redirect("http://public.example/a",
                                           "/b", NP(), r)
        self.assertEqual(dest.url, "http://public.example/b")


class _LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/to-metadata":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path == "/to-private":
            self.send_response(302)
            self.send_header("Location", "http://10.0.0.1/admin")
            self.end_headers()
            return
        if self.path == "/hop":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(("host=" + self.headers.get("Host", "")).encode())

    def log_message(self, *args):
        pass


class TransportIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_loopback_blocked_by_default_policy(self):
        with tools.netpolicy_context(NP()):
            status, _h, body = tools.http_get(self.base + "/")
        self.assertEqual(status, 0)
        self.assertIn("netpolicy", body)
        self.assertIn("loopback", body)

    def test_loopback_allowed_only_with_lab_flag(self):
        with tools.netpolicy_context(NP(allow_loopback_lab=True)):
            status, _h, body = tools.http_get(self.base + "/")
        self.assertEqual(status, 200)
        self.assertIn("host=127.0.0.1", body)

    def test_redirect_to_metadata_blocked_even_in_lab(self):
        with tools.netpolicy_context(NP(allow_private_lab=True)):
            status, _h, body = tools.http_get(self.base + "/to-metadata")
        self.assertEqual(status, 0)
        self.assertIn("metadata", body)

    def test_redirect_to_private_blocked_under_loopback_lab(self):
        with tools.netpolicy_context(NP(allow_loopback_lab=True)):
            status, _h, body = tools.http_get(self.base + "/to-private")
        self.assertEqual(status, 0)
        self.assertIn("private", body)

    def test_redirect_followed_when_hop_is_allowed(self):
        with tools.netpolicy_context(NP(allow_loopback_lab=True)):
            status, _h, _b = tools.http_get(self.base + "/hop")
            status2, headers2, _b2 = tools.http_request(
                self.base + "/hop", follow_redirects=False)
        self.assertEqual(status, 200)
        self.assertEqual(status2, 302)
        self.assertEqual(headers2.get("Location"), "/final")

    def test_redirect_loop_terminates_with_policy_error(self):
        with tools.netpolicy_context(NP(allow_loopback_lab=True, max_redirects=3)):
            status, _h, body = tools.http_get(self.base + "/loop")
        self.assertEqual(status, 0)
        self.assertIn("too many redirects", body)

    def test_dns_rebinding_blocked_at_transport(self):
        # Resolver answers public first, private second: the whole
        # answer is poisoned and no socket opens.
        with netpolicy.resolver_context(lambda h, p: [PUBLIC, "10.0.0.1"]):
            with tools.netpolicy_context(NP()):
                status, _h, body = tools.http_get("http://rebind.test/")
        self.assertEqual(status, 0)
        self.assertIn("private", body)

    def test_pinned_connect_preserves_host_header(self):
        # lab.test resolves (via injected resolver) to the loopback
        # server; the TCP connection is pinned to 127.0.0.1 while the
        # Host header still names lab.test.
        with netpolicy.resolver_context(lambda h, p: ["127.0.0.1"]):
            with tools.netpolicy_context(NP(allow_loopback_lab=True)):
                status, _h, body = tools.http_get(
                    f"http://lab.test:{self.port}/")
        self.assertEqual(status, 200)
        self.assertIn(f"host=lab.test:{self.port}", body)

    def test_tls_probe_destination_policy(self):
        # check_tls goes through _proxy_connect: a metadata target is
        # refused before any handshake (inconclusive, never a finding
        # about the metadata service).
        with tools.netpolicy_context(NP(allow_private_lab=True)):
            findings = tools.check_tls("169.254.169.254", 443)
        self.assertEqual(findings[0]["title"], "TLS check inconclusive")

    def test_pinned_https_connection_keeps_sni_hostname(self):
        conn = tools._PinnedHTTPSConnection(
            "example.com", pinned_ip=PUBLIC,
            context=tools._unverified_context())
        self.assertEqual(conn.host, "example.com")
        self.assertEqual(conn._pinned_ip, PUBLIC)


if __name__ == "__main__":
    unittest.main()
