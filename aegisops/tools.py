"""AegisOps agent tools: perception + action primitives (stdlib only)."""
import http.client, json, os, re, socket, ssl, threading, time
import urllib.request, urllib.error
from datetime import datetime, timezone

from . import netpolicy as _netpolicy

# ---------------------------------------------------------------------------
# Evidence recording (v10): when enabled on the current thread, every HTTP
# exchange is captured so findings can ship bug-bounty-grade receipts
# (raw request/response + reproducible curl). Thread-local so parallel
# probe workers record independently.
# ---------------------------------------------------------------------------
_evidence_local = threading.local()
EVIDENCE_BODY_CAP = 16384

def start_evidence_recording():
    _evidence_local.records = []

def stop_evidence_recording():
    records = getattr(_evidence_local, "records", []) or []
    _evidence_local.records = None
    return records

import contextlib as _contextlib

@_contextlib.contextmanager
def recording_into(records):
    """Record this thread's exchanges into a shared list (race workers)."""
    previous = getattr(_evidence_local, "records", None)
    _evidence_local.records = records
    try:
        yield records
    finally:
        _evidence_local.records = previous

def extend_current_recording(records):
    """Merge worker-thread records into the current probe recording."""
    current = getattr(_evidence_local, "records", None)
    if current is not None:
        current.extend(records or [])

# ---------------------------------------------------------------------------
# Deterministic replay (v10): when a replay map is installed, HTTP helpers
# answer from recorded exchanges instead of the network. Keys are
# (method, url, sha256(body)); identical requests consume recorded
# responses in order (queues), so stateful sequences (login -> reuse,
# coupon races) replay faithfully. Misses are counted, never hidden.
# ---------------------------------------------------------------------------
import hashlib as _hashlib
_REPLAY = None
_REPLAY_MISSES: list = []
_SEED = None
_RACE_COUNTER = 0

def set_seed(seed):
    global _SEED
    _SEED = seed

# v11 replay probe-set restriction: a recording reproduces the probe set
# that produced it. Newer probes must not fire against an older
# recording (their requests would miss and findings would drift), so
# replay installs the recording's probe names and the agent filters to
# them. None = no restriction (live runs, v11 recordings store names).
_REPLAY_PROBES = None

V10_PROBE_NAMES = frozenset({
    "security-headers", "cookies", "cache", "security-txt", "tls",
    "https-redirect", "exposed-files", "cors", "http-methods",
    "directory-listing", "reflection", "open-redirect", "cache-key",
    "idor-bac", "state-machine", "race", "ssrf", "template-injection",
    "sibling-sweep", "jwt-none", "jwt-kid", "user-enumeration",
    "path-traversal", "mass-assignment", "object-injection",
    "graphql-introspection", "reset-poisoning", "monitoring",
    "robots-disclosure", "sourcemap-exposure", "openapi-exposure",
    "error-disclosure", "vibe-keys", "supabase-rls", "firebase-rules",
    "auth-session", "authz-boundary", "auth-lockout", "honeytoken",
})


def set_replay_probes(names):
    global _REPLAY_PROBES
    _REPLAY_PROBES = frozenset(names) if names is not None else None


def replay_probes():
    return _REPLAY_PROBES


# v11 replay route inventory: recordings store the routes discovery
# found, so replay reuses them verbatim instead of re-deriving routes
# from evidence-capped JS bodies (which would drift).
_REPLAY_ROUTES = None


def set_replay_routes(routes_by_url):
    global _REPLAY_ROUTES
    _REPLAY_ROUTES = routes_by_url


def replay_routes():
    return _REPLAY_ROUTES


def replay_active():
    return _REPLAY is not None

def _replay_key(method, url, body, headers=None):
    raw = body.encode() if isinstance(body, str) else (body or b"")
    hdrs = tuple(sorted((k.lower(), v) for k, v in (headers or {}).items()
                        if k.lower() != "user-agent"))
    return (method, url, _hashlib.sha256(raw).hexdigest(), hdrs)

def set_replay(exchanges):
    global _REPLAY
    _REPLAY = {}
    _REPLAY_MISSES.clear()
    for rec in exchanges or []:
        key = _replay_key(rec.get("method", "GET"), rec.get("url", ""),
                          rec.get("request_body") or "",
                          rec.get("request_headers") or {})
        _REPLAY.setdefault(key, []).append(rec)

def clear_replay():
    global _REPLAY
    _REPLAY = None

def replay_misses():
    return list(_REPLAY_MISSES)

def _replay_lookup(method, url, body, headers=None):
    if _REPLAY is None:
        return None
    key = _replay_key(method, url, body, headers)
    queue = _REPLAY.get(key)
    if queue:
        rec = queue.pop(0)
        return (rec.get("status", 0), dict(rec.get("response_headers") or {}),
                rec.get("response_body") or "")
    _REPLAY_MISSES.append({"method": method, "url": url})
    return (0, {}, "replay-miss")

def _record(method, url, req_headers, req_body, status, resp_headers, resp_body):
    records = getattr(_evidence_local, "records", None)
    if records is None:
        return
    def _cap(text):
        text = text or ""
        return text[:EVIDENCE_BODY_CAP], len(text) > EVIDENCE_BODY_CAP
    rb, rb_trunc = _cap(resp_body)
    qb, qb_trunc = _cap(req_body if isinstance(req_body, str) else
                        (req_body.decode("utf-8", "replace") if req_body else ""))
    records.append({
        "method": method, "url": url,
        "request_headers": dict(req_headers or {}),
        "request_body": qb, "request_body_truncated": qb_trunc,
        "status": status,
        "response_headers": dict(resp_headers or {}),
        "response_body": rb, "response_body_truncated": rb_trunc,
    })

def _headers_dict(msg):
    """Headers -> dict, preserving duplicate Set-Cookie (joined with ', ').

    Other duplicates keep the FIRST value: browsers honor the first
    Strict-Transport-Security header, and last-wins collapsing dropped
    real CSP/HSTS values on multi-header responses (50-site FP cause).
    """
    out = {}
    if msg is None:
        return out
    for k, v in msg.items():
        if k.lower() == "set-cookie" and "Set-Cookie" in out:
            out["Set-Cookie"] = out["Set-Cookie"] + ", " + v
        elif k.lower() == "set-cookie":
            out["Set-Cookie"] = v
        elif k not in out:
            out[k] = v
    return out

# Per-target rate limiting (v10 safety): enforced in transport so every
# probe inherits it. Installed by the agent when configured.
_RATE_LIMITER = None

def set_rate_limiter(limiter):
    global _RATE_LIMITER
    _RATE_LIMITER = limiter

def _throttle(url):
    if _RATE_LIMITER is not None and _REPLAY is None:
        from urllib.parse import urlparse as _up
        _RATE_LIMITER.acquire(_up(url).hostname or url)

# v11 TLS perception fix (weak-apps eval: TLS-untrusted recall collapsed
# to 20.8% because every request died at certificate verification and the
# blocked-response guard then suppressed all posture claims). Certificate
# verification failure is itself a TLS finding (check_tls reports it);
# it must not blind the HTTP-layer probes. On a cert-verify failure the
# request retries once over an unverified context, and the recorded
# exchange carries an explicit marker so evidence stays honest about
# how the bytes were obtained.
TLS_UNVERIFIED_MARKER = "X-AegisOps-TLS-Unverified-Retry"
_tls_unverified_hosts: set = set()


def _is_cert_failure(exc):
    text = str(exc).lower()
    return ("certificate" in text or "ssl" in text and "verify" in text
            or isinstance(exc, ssl.SSLCertVerificationError))


def _unverified_context():
    return ssl._create_unverified_context()


# ---------------------------------------------------------------------------
# Network destination policy (v14): every outbound request — initial and
# every redirect hop — is validated by aegisops.netpolicy before a socket
# opens, and direct connections dial the validated ("pinned") IP while
# preserving the Host header and TLS SNI/certificate hostname. Default:
# public destinations only. Authorized-lab loopback/private access is an
# explicit operator flag (set_netpolicy / netpolicy_context, or the
# AEGISOPS_ALLOW_LOOPBACK_LAB / AEGISOPS_ALLOW_PRIVATE_LAB env vars) —
# never a silent default. Replay mode never touches the network and is
# resolved before policy checks in the helpers below.
# ---------------------------------------------------------------------------
_NETPOLICY = None

def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")

def _default_netpolicy():
    return _netpolicy.NetPolicy(
        allow_loopback_lab=_env_flag("AEGISOPS_ALLOW_LOOPBACK_LAB"),
        allow_private_lab=_env_flag("AEGISOPS_ALLOW_PRIVATE_LAB"))

def get_netpolicy():
    """The transport's current destination policy."""
    return _NETPOLICY if _NETPOLICY is not None else _default_netpolicy()

def set_netpolicy(policy):
    """Install the transport destination policy; returns the previous."""
    global _NETPOLICY
    previous = _NETPOLICY
    _NETPOLICY = policy
    return previous

@_contextlib.contextmanager
def netpolicy_context(policy):
    """Run a block under `policy`, restoring the previous policy after."""
    previous = set_netpolicy(policy)
    try:
        yield policy
    finally:
        set_netpolicy(previous)

class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials a pre-validated IP.

    self.host stays the URL hostname, so the Host header http.client
    emits names the intended vhost; only the TCP destination is pinned.
    """
    def __init__(self, *args, pinned_ip=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._pinned_ip = str(pinned_ip)

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a validated IP; SNI and certificate
    hostname verification still use the URL hostname (self.host)."""
    def __init__(self, *args, pinned_ip=None, **kwargs):
        super().__init__(*args, **kwargs)
        self._pinned_ip = str(pinned_ip)

    def connect(self):
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)

class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ip):
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(
                host, pinned_ip=self._pinned_ip, **kw), req)

class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ip, context=None):
        super().__init__(context=context)
        self._pinned_ip = pinned_ip

    def https_open(self, req):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(
                host, pinned_ip=self._pinned_ip, **kw),
            req, context=self._context)

def _proxy_applies(dest):
    """True when an env HTTP proxy would carry this destination.

    Loopback destinations always go direct (mirrors _proxy_connect).
    When a proxy does apply, the proxy performs final resolution: the
    caller still validates the URL and its own DNS answer immediately
    before the request is handed over, but the connect cannot be
    pinned from here — a documented residual TOCTOU (see netpolicy).
    """
    if dest.canonical.ip is not None and \
            _netpolicy.classify_ip(dest.canonical.ip) == "loopback":
        return False
    if dest.host == "localhost" or dest.host.endswith(".localhost"):
        return False
    # A destination pinned to a loopback address is this host, whatever
    # name resolved to it: proxying it would send the request to the
    # proxy's loopback (or nowhere), never the validated destination.
    if _netpolicy.classify_ip(dest.pinned_ip) == "loopback":
        return False
    if dest.scheme not in urllib.request.getproxies():
        return False
    return not urllib.request.proxy_bypass(dest.host)

def _policy_opener(dest, unverified):
    context = _unverified_context() if unverified else ssl.create_default_context()
    handlers = [_NoRedirect()]
    if _proxy_applies(dest):
        handlers.append(urllib.request.ProxyHandler())
        handlers.append(urllib.request.HTTPSHandler(context=context))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
        handlers.append(_PinnedHTTPHandler(dest.pinned_ip))
        handlers.append(_PinnedHTTPSHandler(dest.pinned_ip, context=context))
    return urllib.request.build_opener(*handlers)

_REDIRECT_CODES = (301, 302, 303, 307, 308)

def _policy_open(req, timeout, follow_redirects=True, unverified=False):
    """Open req under the destination policy.

    Validates the initial URL, connects to the pinned IP, and
    revalidates every redirect hop before following it. Raises
    NetPolicyError on policy refusal and HTTPError for HTTP error
    statuses (including unfollowed redirects), matching the urllib
    behavior the helpers were built on.
    """
    from urllib.parse import urljoin as _urljoin
    policy = get_netpolicy()
    url = req.full_url
    method = req.get_method()
    data = req.data
    headers = dict(req.headers)
    redirects = 0
    while True:
        dest = _netpolicy.validate_url(url, policy)
        # One connection per request: ask the server to close so
        # keep-alive sockets never linger in CLOSE-WAIT (observed as
        # multi-minute stalls against HTTP/1.1 test servers).
        if not any(k.lower() == "connection" for k in headers):
            headers["Connection"] = "close"
        hop_req = urllib.request.Request(dest.url, data=data,
                                         headers=headers, method=method)
        opener = _policy_opener(dest, unverified)
        try:
            resp = opener.open(hop_req, timeout=timeout)
            status, resp_headers = resp.status, resp.headers
        except urllib.error.HTTPError as e:
            resp, status, resp_headers = e, e.code, e.headers
        if status in _REDIRECT_CODES:
            location = resp_headers.get("Location") if resp_headers else None
            if follow_redirects and location:
                try:
                    resp.close()
                except Exception:
                    pass
                redirects += 1
                if redirects > policy.max_redirects:
                    raise _netpolicy.NetPolicyError(
                        f"too many redirects (>{policy.max_redirects})")
                if status in (301, 302, 303) and method not in ("GET", "HEAD"):
                    method, data = "GET", None
                    headers = {k: v for k, v in headers.items()
                               if k.lower() not in ("content-length", "content-type")}
                else:
                    headers = {k: v for k, v in headers.items()
                               if k.lower() != "content-length"}
                url = _urljoin(dest.url, location)
                continue
            if isinstance(resp, urllib.error.HTTPError):
                raise resp
            raise urllib.error.HTTPError(dest.url, status,
                                         "redirect not followed",
                                         resp_headers, resp)
        if isinstance(resp, urllib.error.HTTPError):
            raise resp
        return resp

def _open_with_tls_retry(req, timeout, follow_redirects=True):
    """Open req under policy; on certificate-verification failure retry
    unverified (the retry revalidates and re-pins every hop).
    Returns (response, used_unverified). Raises on other failures."""
    try:
        return _policy_open(req, timeout, follow_redirects), False
    except Exception as e:
        if isinstance(e, _netpolicy.NetPolicyError) or not _is_cert_failure(e):
            raise
        host = urllib.request.urlparse(req.full_url).hostname or ""
        _tls_unverified_hosts.add(host)
        return _policy_open(req, timeout, follow_redirects,
                            unverified=True), True


def tls_unverified_hosts():
    return sorted(_tls_unverified_hosts)


def http_get(url, timeout=8):
    replayed = _replay_lookup("GET", url, "")
    if replayed is not None:
        return replayed
    _throttle(url)
    hdrs = {"User-Agent": "AegisOps-Agent/1.0"}
    req = urllib.request.Request(url, headers=hdrs)
    try:
        r, unverified = _open_with_tls_retry(req, timeout)
        with r:
            body = r.read(65536).decode("utf-8", "replace")
            rec_hdrs = dict(hdrs)
            if unverified:
                rec_hdrs[TLS_UNVERIFIED_MARKER] = "certificate verification failed; retried unverified"
            _record("GET", url, rec_hdrs, "", r.status, _headers_dict(r.headers), body)
            return r.status, _headers_dict(r.headers), body
    except urllib.error.HTTPError as e:
        # v11: error bodies carry evidence (DB error signatures, stack
        # traces) — read them instead of discarding.
        err_body = e.read(65536).decode("utf-8", "replace") if e.fp else ""
        _record("GET", url, hdrs, "", e.code, _headers_dict(e.headers), err_body)
        return e.code, _headers_dict(e.headers), err_body
    except Exception as e:
        _record("GET", url, hdrs, "", 0, {}, f"error: {e}")
        return 0, {}, f"error: {e}"

def http_get_large(url, cap=2_000_000, timeout=10):
    """GET with a larger body cap for JS bundle mining (v11 discovery).

    SPA bundles run to megabytes; the 64KB evidence cap hides most
    route strings. Bounded at `cap` bytes; same TLS retry and replay
    lookup as http_get. Evidence recording still caps stored bodies —
    replay fidelity for discovery comes from the recording's stored
    route inventory, not from re-reading bundle bytes.
    """
    replayed = _replay_lookup("GET", url, "")
    if replayed is not None:
        return replayed
    _throttle(url)
    hdrs = {"User-Agent": "AegisOps-Agent/1.0"}
    req = urllib.request.Request(url, headers=hdrs)
    try:
        r, unverified = _open_with_tls_retry(req, timeout)
        with r:
            body = r.read(cap).decode("utf-8", "replace")
            rec_hdrs = dict(hdrs)
            if unverified:
                rec_hdrs[TLS_UNVERIFIED_MARKER] = "certificate verification failed; retried unverified"
            _record("GET", url, rec_hdrs, "", r.status, _headers_dict(r.headers), body)
            return r.status, _headers_dict(r.headers), body
    except urllib.error.HTTPError as e:
        err_body = e.read(65536).decode("utf-8", "replace") if e.fp else ""
        _record("GET", url, hdrs, "", e.code, _headers_dict(e.headers), err_body)
        return e.code, _headers_dict(e.headers), err_body
    except Exception as e:
        _record("GET", url, hdrs, "", 0, {}, f"error: {e}")
        return 0, {}, f"error: {e}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def http_request(url, method="GET", headers=None, timeout=8, follow_redirects=True):
    """General request helper. Returns (status, headers dict, body)."""
    hdrs = {"User-Agent": "AegisOps-Agent/1.0"}
    if headers:
        hdrs.update(headers)
    replayed = _replay_lookup(method, url, "", hdrs)
    if replayed is not None:
        return replayed
    _throttle(url)
    req = urllib.request.Request(url, headers=hdrs, method=method)
    try:
        r, unverified = _open_with_tls_retry(req, timeout,
                                             follow_redirects=follow_redirects)
        with r:
            body = r.read(65536).decode("utf-8", "replace")
            rec_hdrs = dict(hdrs)
            if unverified:
                rec_hdrs[TLS_UNVERIFIED_MARKER] = "certificate verification failed; retried unverified"
            _record(method, url, rec_hdrs, "", r.status, _headers_dict(r.headers), body)
            return r.status, _headers_dict(r.headers), body
    except urllib.error.HTTPError as e:
        err_body = e.read(65536).decode("utf-8", "replace") if e.fp else ""
        _record(method, url, hdrs, "", e.code, _headers_dict(e.headers), err_body)
        return e.code, _headers_dict(e.headers), err_body
    except Exception as e:
        _record(method, url, hdrs, "", 0, {}, f"error: {e}")
        return 0, {}, f"error: {e}"

SECURITY_HEADERS = {
    "Content-Security-Policy": ("high", "Missing CSP allows XSS impact amplification."),
    "Strict-Transport-Security": ("medium", "Missing HSTS allows protocol downgrade."),
    "X-Content-Type-Options": ("low", "Missing nosniff enables MIME sniffing."),
    "X-Frame-Options": ("medium", "Missing frame protection enables clickjacking."),
    "Referrer-Policy": ("low", "Missing referrer policy leaks URLs to third parties."),
    "Permissions-Policy": ("low", "Missing permissions policy leaves powerful features unrestricted."),
}

EXPOSED_PATHS = ["/.env", "/.env.bak", "/.git/config", "/.git/HEAD", "/wp-config.php.bak",
                 "/config.json.bak", "/.aws/credentials", "/backup.sql", "/phpinfo.php",
                 "/.svn/entries", "/server-status", "/actuator/env", "/actuator/heapdump"]

def _parse_csp(value):
    directives = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives

def check_header_values(url, headers):
    """Value analysis for headers that ARE present (v10 depth).

    Presence is not protection: a CSP with 'unsafe-inline' or a 1-day HSTS
    max-age looks configured and protects almost nothing. Emits findings
    under the security-headers check (same probe, deeper analysis).
    """
    findings = []
    lower = {k.lower(): v for k, v in headers.items()}
    csp = lower.get("content-security-policy")
    if csp:
        directives = _parse_csp(csp)
        script_src = directives.get("script-src", directives.get("default-src", []))
        # CSP3: when a nonce or hash is present, browsers IGNORE
        # 'unsafe-inline' — flagging it then is a semantic overclaim.
        nonce_governed = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                             or s == "'strict-dynamic'" for s in script_src)
        if "'unsafe-inline'" in script_src and not nonce_governed:
            findings.append({"check": "security-headers", "severity": "medium",
                             "title": "CSP allows 'unsafe-inline' scripts",
                             "target": url, "evidence": f"Content-Security-Policy: {csp[:160]}",
                             "why": "'unsafe-inline' re-enables inline script execution, defeating CSP's XSS mitigation.",
                             "fix": "Remove 'unsafe-inline'; use nonces or hashes for inline scripts."})
        if "'unsafe-eval'" in script_src:
            findings.append({"check": "security-headers", "severity": "medium",
                             "title": "CSP allows 'unsafe-eval'",
                             "target": url, "evidence": f"Content-Security-Policy: {csp[:160]}",
                             "why": "'unsafe-eval' permits eval()-style code execution, widening XSS impact.",
                             "fix": "Remove 'unsafe-eval'; refactor dynamic code evaluation out of the client."})
        if "*" in script_src:
            findings.append({"check": "security-headers", "severity": "high",
                             "title": "CSP script source is wildcard (*)",
                             "target": url, "evidence": f"Content-Security-Policy: {csp[:160]}",
                             "why": "A wildcard script source lets any origin supply executable script — CSP in name only.",
                             "fix": "Restrict script-src to 'self' plus explicit trusted origins."})
        if "default-src" not in directives and "script-src" not in directives:
            findings.append({"check": "security-headers", "severity": "low",
                             "title": "CSP sets neither default-src nor script-src",
                             "target": url, "evidence": f"Content-Security-Policy: {csp[:160]}",
                             "why": "Without a script source restriction, script loading is unrestricted by default.",
                             "fix": "Add default-src 'self' (or an explicit script-src) to the policy."})
    hsts = lower.get("strict-transport-security")
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts)
        if m and int(m.group(1)) < 15552000:
            findings.append({"check": "security-headers", "severity": "low",
                             "title": f"HSTS max-age too short ({m.group(1)}s < 180 days)",
                             "target": url, "evidence": f"Strict-Transport-Security: {hsts[:120]}",
                             "why": "Short HSTS windows let downgrade attacks return between visits.",
                             "fix": "Raise max-age to at least 31536000 (1 year) with includeSubDomains."})
        if "includesubdomains" not in hsts.lower():
            findings.append({"check": "security-headers", "severity": "low",
                             "title": "HSTS missing includeSubDomains",
                             "target": url, "evidence": f"Strict-Transport-Security: {hsts[:120]}",
                             "why": "Subdomains remain downgradeable without includeSubDomains.",
                             "fix": "Add includeSubDomains (after verifying every subdomain supports HTTPS)."})
    xcto = lower.get("x-content-type-options")
    if xcto and xcto.strip().lower() != "nosniff":
        findings.append({"check": "security-headers", "severity": "low",
                         "title": "X-Content-Type-Options is not 'nosniff'",
                         "target": url, "evidence": f"X-Content-Type-Options: {xcto[:80]}",
                         "why": "Only the exact 'nosniff' value disables MIME sniffing.",
                         "fix": "Set X-Content-Type-Options: nosniff."})
    rp = lower.get("referrer-policy")
    if rp and rp.strip().lower() == "unsafe-url":
        findings.append({"check": "security-headers", "severity": "low",
                         "title": "Referrer-Policy is unsafe-url",
                         "target": url, "evidence": f"Referrer-Policy: {rp[:80]}",
                         "why": "unsafe-url sends full URLs (with tokens in query strings) to every third party.",
                         "fix": "Use Referrer-Policy: no-referrer or strict-origin-when-cross-origin."})
    xfo = lower.get("x-frame-options")
    if xfo and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
        findings.append({"check": "security-headers", "severity": "low",
                         "title": "X-Frame-Options has an ineffective value",
                         "target": url, "evidence": f"X-Frame-Options: {xfo[:80]}",
                         "why": "Browsers ignore unrecognized X-Frame-Options values, leaving clickjacking open.",
                         "fix": "Set X-Frame-Options: DENY (or SAMEORIGIN), or CSP frame-ancestors."})
    return findings

def check_security_headers(url, headers):
    findings = []
    lower = {k.lower(): v for k, v in headers.items()}
    for name, (sev, why) in SECURITY_HEADERS.items():
        if name.lower() not in lower:
            findings.append({"check": "security-headers", "severity": sev,
                             "title": f"Missing {name} header", "target": url,
                             "evidence": f"Response headers lack {name}",
                             "why": why,
                             "fix": f"Add header: {name} (see README hardening snippets)."})
    findings += check_header_values(url, headers)
    if "x-powered-by" in lower:
        findings.append({"check": "info-leak", "severity": "low",
                         "title": "X-Powered-By header discloses stack", "target": url,
                         "evidence": lower["x-powered-by"],
                         "why": "Version disclosure speeds up attacker fingerprinting.",
                         "fix": "Remove X-Powered-By at the server/framework layer."})
    return findings

EXPOSED_SIGNATURES = {
    "/.env": ("KEY= assignment lines", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=")),
    "/.env.bak": ("KEY= assignment lines", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=")),
    "/.git/config": ("git config [core]", re.compile(r"\[core\]|repositoryformatversion")),
    "/.git/HEAD": ("git ref", re.compile(r"^ref:\s", re.M)),
    "/wp-config.php.bak": ("wp-config constants", re.compile(r"DB_PASSWORD|define\(|<\?php")),
    "/.aws/credentials": ("AWS credentials", re.compile(r"aws_access_key_id|\[default\]")),
    "/backup.sql": ("SQL dump", re.compile(r"CREATE TABLE|INSERT INTO|mysqldump|-- MySQL")),
    "/phpinfo.php": ("phpinfo output", re.compile(r"phpinfo\(\)|PHP Version")),
    "/.svn/entries": ("svn entries", re.compile(r"^\d+\s*$", re.M)),
    "/server-status": ("Apache status", re.compile(r"Apache Server Status|Server uptime|Total accesses")),
    "/actuator/env": ("actuator env", re.compile(r"propertySources|activeProfiles")),
    "/actuator/heapdump": ("HPROF heap dump", re.compile(r"JAVA PROFILE")),
}

GENERIC_EXPOSED_SIGNATURES = (
    ("private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("KEY= assignment lines", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=")),
    ("credential assignment", re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*\S+")),
    ("SQL dump", re.compile(r"CREATE TABLE|INSERT INTO|mysqldump|-- MySQL")),
    ("git config [core]", re.compile(r"\[core\]|repositoryformatversion")),
)

SENSITIVE_PATH_TOKENS = ("private", "secret", "credential", "passwd",
                         "password", "backup", ".env", "keys", "key.pem",
                         "config", ".git", ".svn", "dump", ".sql",
                         "actuator", "internal")


def _exposed_signature_matches(path, body):
    """Per-path content signature: a 200 alone proves nothing (SPA shells)."""
    if path == "/config.json.bak":
        try:
            doc = json.loads(body)
            return "JSON config object" if isinstance(doc, dict) and doc else None
        except Exception:
            return None
    sig = EXPOSED_SIGNATURES.get(path)
    if sig and sig[1].search(body or ""):
        return sig[0]
    # v11: discovered sensitive-looking paths get generic secret-content
    # signatures (same soft-404 baseline defense applies upstream).
    if any(tok in path.lower() for tok in SENSITIVE_PATH_TOKENS):
        for name, pattern in GENERIC_EXPOSED_SIGNATURES:
            if pattern.search(body or ""):
                return name
        # A secret-named file (keys.txt, credentials.txt, id_rsa…)
        # served as short plain text under a sensitive path is exposure
        # whatever its exact bytes; HTML shells are excluded and the
        # soft-404 baseline comparison already ran upstream.
        basename = path.rsplit("/", 1)[-1].lower()
        if (basename in ("keys.txt", "secret.txt", "secrets.txt",
                         "credentials.txt", "private.key", "id_rsa",
                         "keys.json", "credentials.json")
                and body and len(body) < 4096
                and "<html" not in body[:512].lower()):
            return "secret-named file served as plain text"
    return None

def check_exposed_paths(base, routes=None):
    """Sensitive-file exposure with soft-404 defense (weak-apps FP fix).

    SPAs return their shell (HTTP 200) for every path; firing Critical on
    status alone produced 26 FPs in the weak-apps evaluation. Defense:
    (1) a nonexistent-baseline fetch — responses identical to the
    baseline are the shell, not a file; (2) per-path content signatures
    (KEY= lines, [core], ref:, SQL dump markers…) must match.
    """
    findings = []
    base = base.rstrip("/")
    bstatus, _bh, bbody = http_get(base + "/aegisops-nonexistent-9f3a-baseline", timeout=5)
    baseline_hash = _hashlib.sha256((bbody or "").encode()).hexdigest() if bstatus == 200 else None
    # v11: discovered sensitive-looking paths join the conventional list
    # (S2 lesson: /private/keys.txt is not in any hard-coded list).
    # Discovered sensitive directories also get common secret filenames
    # probed beneath them (robots advertises /private/, not the file).
    paths = list(EXPOSED_PATHS)
    secret_filenames = ("keys.txt", "secret.txt", "secrets.txt",
                        "credentials.txt", "private.key", "id_rsa",
                        ".env", "backup.sql", "config.json", "keys.json")
    for r in (routes or []):
        p = r["path"]
        if p not in paths and any(tok in p.lower() for tok in SENSITIVE_PATH_TOKENS):
            paths.append(p)
        if p.endswith("/") and any(tok in p.lower() for tok in SENSITIVE_PATH_TOKENS):
            for fname in secret_filenames:
                cand = p + fname
                if cand not in paths:
                    paths.append(cand)
    for path in paths[:48]:
        status, _, body = http_get(base + path, timeout=5)
        if status != 200 or not body or "404" in body[:200]:
            continue
        if baseline_hash and _hashlib.sha256(body.encode()).hexdigest() == baseline_hash:
            continue  # soft-404 shell, not a served file
        sig = _exposed_signature_matches(path, body)
        if not sig:
            continue
        findings.append({"check": "exposed-files", "severity": "critical",
                         "title": f"Sensitive file publicly reachable: {path}",
                         "target": base + path,
                         "evidence": (f"HTTP 200, {len(body)} bytes, content signature: {sig}"
                                      + ("; differs from soft-404 baseline" if baseline_hash else "")),
                         "why": "Secrets/source exposure leads directly to compromise.",
                         "fix": "Block the path at the edge and rotate any exposed secrets."})
    return findings

TLS_VERSIONS = ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_TLS_CONSTANTS = {
    "TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

def evaluate_tls_observations(obs):
    """Pure TLS policy evaluator (v10): observations -> findings.

    obs keys: host, versions (dict version->offered bool), days_to_expiry
    (int|None), not_after (str), self_signed (bool), hostname_match
    (bool|None), negotiated (str|None). Separated from the handshake code
    so every policy boundary is unit-testable without a live server.
    """
    findings = []
    host = obs.get("host", "")
    versions = obs.get("versions") or {}
    if versions and not any(versions.get(v) for v in TLS_VERSIONS):
        # No handshake succeeded at all (proxy/transport failure): TLS
        # 1.3 absence is NOT proven — claiming it was 18 FPs in the
        # 50-site evaluation. Report inconclusive, never a posture claim.
        return [{"check": "tls", "severity": "info",
                 "title": "TLS posture inconclusive: no handshake succeeded",
                 "target": host,
                 "evidence": "protocol matrix: " + ", ".join(
                     f"{v}=failed" for v in TLS_VERSIONS),
                 "why": "Every TLS handshake failed at transport level; no TLS property was observed, so no posture claim is made.",
                 "fix": "Re-run from a network position with working TLS egress."}]
    deprecated = [v for v in ("TLSv1", "TLSv1.1") if versions.get(v)]
    if deprecated:
        findings.append({"check": "tls", "severity": "medium",
                         "title": f"Deprecated TLS version(s) offered: {', '.join(deprecated)}",
                         "target": host,
                         "evidence": "protocol matrix: " + ", ".join(
                             f"{v}={'offered' if versions.get(v) else 'refused'}" for v in TLS_VERSIONS),
                         "why": "TLS 1.0/1.1 have known weaknesses (BEAST/POODLE class) and are banned by PCI DSS and modern baselines.",
                         "fix": "Disable TLS < 1.2 at the terminator; offer TLS 1.2+ only."})
    if versions and not versions.get("TLSv1.3"):
        findings.append({"check": "tls", "severity": "low",
                         "title": "TLS 1.3 not offered",
                         "target": host,
                         "evidence": "protocol matrix: TLSv1.3=refused",
                         "why": "TLS 1.3 removes legacy handshake weaknesses and improves latency; its absence signals an aging terminator config.",
                         "fix": "Enable TLS 1.3 alongside 1.2 at the terminator."})
    days = obs.get("days_to_expiry")
    if days is not None:
        if days < 0:
            findings.append({"check": "tls", "severity": "critical",
                             "title": f"TLS certificate EXPIRED {-days} days ago",
                             "target": host, "evidence": obs.get("not_after", ""),
                             "why": "An expired certificate breaks trust for every visitor and trains users to click through warnings.",
                             "fix": "Renew immediately and automate renewal (ACME) with expiry alerting."})
        elif days < 21:
            findings.append({"check": "tls", "severity": "high",
                             "title": f"TLS certificate expires in {days} days",
                             "target": host, "evidence": obs.get("not_after", ""),
                             "why": "Expired certificates break trust and availability.",
                             "fix": "Renew now and automate renewal (ACME)."})
        elif days < 45:
            findings.append({"check": "tls", "severity": "medium",
                             "title": f"TLS certificate expires in {days} days (< 45-day window)",
                             "target": host, "evidence": obs.get("not_after", ""),
                             "why": "Inside 45 days, a failed renewal becomes an outage; short-lived certs need automation headroom.",
                             "fix": "Renew within this window and automate renewal (ACME)."})
    if obs.get("self_signed"):
        findings.append({"check": "tls", "severity": "medium",
                         "title": "Self-signed TLS certificate in production path",
                         "target": host, "evidence": "issuer == subject on leaf certificate",
                         "why": "Self-signed certificates cannot be chain-validated by clients and normalize warning click-through.",
                         "fix": "Install a publicly trusted certificate (ACME) or distribute the internal CA to all clients."})
    if obs.get("hostname_match") is False:
        findings.append({"check": "tls", "severity": "high",
                         "title": "TLS certificate hostname mismatch",
                         "target": host, "evidence": f"certificate does not cover {host}",
                         "why": "Hostname mismatch means the presented certificate was issued for a different name — misconfiguration or interception.",
                         "fix": "Reissue the certificate with SANs covering every served hostname."})
    return findings

def _proxy_connect(host, port, timeout=6):
    """Open a TCP connection to host:port, via the env HTTP proxy when set.

    Corporate/sandbox networks often require CONNECT tunneling; a direct
    socket there fails while HTTPS demonstrably works (50-site FP cause).
    Returns a connected socket or raises.
    """
    import os
    from urllib.parse import urlparse as _up
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or \
        os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY")
    # v14 destination policy: the TLS probe's target is judged before
    # any socket opens (literal/localhost/metadata checks always apply;
    # DNS answers must all pass). The pinned IP is dialed directly, or
    # named in the proxy CONNECT so the proxy cannot be rebound to a
    # different address than the one validated here.
    pinned = None
    try:
        pinned = _netpolicy.validate_host_destination(host, port,
                                                      get_netpolicy())
    except _netpolicy.NetPolicyError as e:
        if e.kind != "resolution" or not proxy:
            raise OSError(str(e))
        # Resolution failed locally but a proxy will resolve the name;
        # literal/metadata/domain checks above already passed.
    if not proxy or host in ("127.0.0.1", "localhost", "::1"):
        return socket.create_connection((str(pinned) if pinned else host, port),
                                        timeout=timeout)
    p = _up(proxy if "://" in proxy else "http://" + proxy)
    sock = socket.create_connection((p.hostname, p.port or 8080), timeout=timeout)
    authority = f"{pinned}:{port}" if pinned else f"{host}:{port}"
    req = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    if p.username:
        import base64
        cred = base64.b64encode(f"{p.username}:{p.password or ''}".encode()).decode()
        req += f"Proxy-Authorization: Basic {cred}\r\n"
    req += "\r\n"
    sock.sendall(req.encode())
    # Read the CONNECT response header byte-by-byte: a buffered recv can
    # swallow the first TLS bytes that arrive in the same packet, and
    # wrap_socket would then hang waiting for a ServerHello that was
    # already consumed.
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(1)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 8192:
            break
    status_line = buf.split(b"\r\n", 1)[0].decode("latin1", "replace")
    if " 200" not in status_line:
        sock.close()
        raise OSError(f"proxy CONNECT failed: {status_line}")
    return sock


def _tls_handshake(host, port, version=None, verify=True):
    """One handshake attempt. Returns (ok, cert_dict|None, negotiated|None)."""
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    if version is not None:
        const = _TLS_CONSTANTS[version]
        ctx.minimum_version = const
        ctx.maximum_version = const
    try:
        with _proxy_connect(host, port, timeout=15) as sock:
            sock.settimeout(15)
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert() if verify else {}
                return True, cert, ss.version()
    except Exception:
        return False, None, None


def _tls_handshake_retry(host, port, version=None, verify=True, attempts=2):
    """Handshake with one retry: a single timeout (slow proxy, packet
    loss) must not become a false 'version refused' claim."""
    result = (False, None, None)
    for _ in range(attempts):
        result = _tls_handshake(host, port, version=version, verify=verify)
        if result[0]:
            return result
    return result

def _cert_name(cert, field):
    parts = []
    for rdn in cert.get(field, ()):
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts)

def _hostname_matches(cert, host):
    # IP SANs ('IP Address' entries) cover IP-literal hosts; DNS SANs
    # cover names. Checking only DNS SANs false-positives IP targets.
    sans = [v for kind, v in cert.get("subjectAltName", ())
            if kind in ("DNS", "IP Address")]
    if sans:
        names = sans
    else:
        subject = _cert_name(cert, "subject")
        names = [subject.split("CN=")[-1]] if "CN=" in subject else []
    if not names:
        return None
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and host.endswith(name[1:]) and host.count(".") == name.count("."):
            return True
    return False

def _decode_cert_der(der):
    """Decode a DER certificate to the getpeercert() dict shape (stdlib)."""
    try:
        import base64, tempfile
        pem = ("-----BEGIN CERTIFICATE-----\n"
               + base64.encodebytes(der).decode()
               + "-----END CERTIFICATE-----\n")
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as fh:
            fh.write(pem)
            fh.flush()
            return ssl._ssl._test_decode_cert(fh.name)
    except Exception:
        return {}

def _tls_cert_unverified(host, port):
    """Fetch + decode the leaf cert without verification (for self-signed)."""
    ctx = ssl._create_unverified_context()
    try:
        with _proxy_connect(host, port, timeout=15) as sock:
            sock.settimeout(15)
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                return _decode_cert_der(der) if der else {}
    except Exception:
        return {}

_TLS_OBS_LOG: list = []
_REPLAY_TLS = None

def set_replay_tls(obs_by_host):
    global _REPLAY_TLS
    _REPLAY_TLS = dict(obs_by_host or {})

def tls_observations_log():
    return list(_TLS_OBS_LOG)

def check_tls(host, port=443):
    """Deep TLS probe (v10): protocol matrix + certificate policy.

    Offers each TLS version separately (1.0-1.3), then evaluates expiry
    windows, self-signed status, and hostname coverage. Handshake failures
    that prevent any observation stay an honest 'inconclusive' info.
    Under deterministic replay, recorded observations are re-evaluated.
    """
    if _REPLAY_TLS is not None and host in _REPLAY_TLS:
        return evaluate_tls_observations(_REPLAY_TLS[host])
    ok, cert, negotiated = _tls_handshake_retry(host, port)
    if not ok:
        # Verified handshake failed (e.g. self-signed): retry unverified to
        # still observe the protocol matrix, and report what we can prove.
        ok_u, _c, negotiated_u = _tls_handshake_retry(host, port, verify=False)
        if not ok_u:
            return [{"check": "tls", "severity": "info",
                     "title": "TLS check inconclusive", "target": host,
                     "evidence": "handshake failed (verified and unverified)",
                     "why": "Could not complete handshake.",
                     "fix": "Verify manually."}]
        versions = {}
        for v in TLS_VERSIONS:
            offered, _c2, _n = _tls_handshake_retry(host, port, version=v, verify=False)
            versions[v] = offered
        cert_u = _tls_cert_unverified(host, port)
        days_u = None
        not_after_u = cert_u.get("notAfter", "")
        if not_after_u:
            try:
                exp = datetime.strptime(not_after_u, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_u = (exp - datetime.now(timezone.utc)).days
            except Exception:
                days_u = None
        self_signed_u = bool(cert_u) and _cert_name(cert_u, "issuer") == _cert_name(cert_u, "subject") \
            and _cert_name(cert_u, "issuer") != ""
        obs_u = {"host": host, "versions": versions, "days_to_expiry": days_u,
                 "not_after": not_after_u, "self_signed": self_signed_u,
                 "hostname_match": _hostname_matches(cert_u, host) if cert_u else None,
                 "negotiated": negotiated_u}
        _TLS_OBS_LOG.append(obs_u)
        findings = evaluate_tls_observations(obs_u)
        if not findings:
            findings = [{"check": "tls", "severity": "info",
                         "title": "TLS check inconclusive", "target": host,
                         "evidence": "verified handshake failed; unverified observation incomplete",
                         "why": "Could not complete handshake.",
                         "fix": "Verify manually."}]
        return findings
    versions = {}
    for v in TLS_VERSIONS:
        offered, _c2, _n = _tls_handshake_retry(host, port, version=v, verify=False)
        versions[v] = offered
    days = None
    not_after = (cert or {}).get("notAfter", "")
    if not_after:
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
        except Exception:
            days = None
    self_signed = bool(cert) and _cert_name(cert, "issuer") == _cert_name(cert, "subject") \
        and _cert_name(cert, "issuer") != ""
    obs = {"host": host, "versions": versions, "days_to_expiry": days,
           "not_after": not_after, "self_signed": self_signed,
           "hostname_match": _hostname_matches(cert or {}, host),
           "negotiated": negotiated}
    _TLS_OBS_LOG.append(obs)
    return evaluate_tls_observations(obs)

_OSV_CACHE: dict = {}

def _osv_querybatch(queries):
    """OSV batch query through the evidence/replay transport.

    Successful responses are cached per process: benchmark/verify flows
    query the same package set repeatedly, and re-asking a flaky proxy
    for identical data only manufactures outages.
    """
    url = "https://api.osv.dev/v1/querybatch"
    payload = json.dumps({"queries": queries})
    hdrs = {"Content-Type": "application/json", "User-Agent": "AegisOps-Agent/1.0"}
    replayed = _replay_lookup("POST", url, payload, hdrs)
    if replayed is not None:
        status, _h, body = replayed
        if status != 200:
            raise RuntimeError(f"OSV replay status {status}")
        return json.loads(body)
    if payload in _OSV_CACHE:
        _record("POST", url, hdrs, payload, 200, {}, _OSV_CACHE[payload][1])
        return _OSV_CACHE[payload][0]
    # Retry transient network failures (proxy blips): 5 attempts, backoff.
    last_exc = None
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, data=payload.encode(), headers=hdrs)
            # v14: even this fixed first-party endpoint goes through the
            # policy-bound transport (validated + pinned like any probe).
            r, _unverified = _open_with_tls_retry(req, timeout=25)
            with r:
                body = r.read().decode()
                _record("POST", url, hdrs, payload, r.status, dict(r.headers), body)
                parsed = json.loads(body)
                _OSV_CACHE[payload] = (parsed, body)
                return parsed
        except Exception as e:  # noqa: BLE001 - retried, then surfaced honestly
            last_exc = e
            _record("POST", url, hdrs, payload, 0, {},
                    f"OSV request failed (attempt {attempt + 1}/5): {type(e).__name__}: {e}")
            if attempt < 4:
                time.sleep(2.0 * (attempt + 1))
    raise last_exc

def cvss31_base_score(vector):
    """CVSS 3.1 base score from a vector string (stdlib implementation).

    OSV severity entries carry vector strings ("CVSS:3.1/AV:N/..."), not
    numbers — float() on them silently defaults every advisory to high.
    Returns None when the vector is unparseable.
    """
    try:
        parts = {}
        for seg in str(vector).split("/"):
            if ":" in seg and not seg.startswith("CVSS"):
                k, v = seg.split(":", 1)
                parts[k] = v
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
        ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
        scope_changed = parts["S"] == "C"
        pr_table = ({"N": 0.85, "L": 0.68, "H": 0.50} if scope_changed
                    else {"N": 0.85, "L": 0.62, "H": 0.27})
        pr = pr_table[parts["PR"]]
        cia = {"N": 0.0, "L": 0.22, "H": 0.56}
        c, i, a = cia[parts["C"]], cia[parts["I"]], cia[parts["A"]]
        iss = 1 - ((1 - c) * (1 - i) * (1 - a))
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploit = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        import math
        if scope_changed:
            score = min(1.08 * (impact + exploit), 10)
        else:
            score = min(impact + exploit, 10)
        return math.ceil(score * 10) / 10
    except Exception:
        return None


def _osv_severity(vuln):
    """Map an OSV vuln record to a severity label via its CVSS data."""
    best = None
    for s in (vuln.get("severity") or []):
        raw = s.get("score", "")
        score = cvss31_base_score(raw)
        if score is None:
            try:
                score = float(raw)
            except Exception:
                continue
        best = score if best is None else max(best, score)
    if best is None:
        return "high"  # no score published: keep the conservative default
    return ("critical" if best >= 9 else "high" if best >= 7
            else "medium" if best >= 4 else "low")


def check_dependencies_osv(packages):
    """packages: list of (name, version, ecosystem). Uses free OSV API (no key)."""
    findings = []
    if not packages:
        return findings
    queries = [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v, eco in packages]
    try:
        data = _osv_querybatch(queries)
        for (n, v, eco), res in zip(packages, data.get("results", [])):
            vulns = res.get("vulns") or []
            for vuln in vulns[:3]:
                sev = _osv_severity(vuln)
                fixed = ""
                for aff in (vuln.get("affected") or []):
                    for rng in (aff.get("ranges") or []):
                        for ev in (rng.get("events") or []):
                            if "fixed" in ev:
                                fixed = ev["fixed"]
                findings.append({"check": "dependencies", "severity": sev,
                                 "title": f"{n} {v} affected by {vuln.get('id','?')}",
                                 "target": f"{eco}:{n}@{v}",
                                 "evidence": (vuln.get("summary") or "")[:160],
                                 "why": "Known-vulnerable dependency in production.",
                                 "fix": (f"Upgrade {n} to {fixed}; re-run AegisOps to verify."
                                         if fixed else "Upgrade to a fixed version; re-run AegisOps to verify.")})
    except Exception as e:
        # Evidence must stay byte-stable across live runs and replays:
        # the findings hash covers "evidence", and the live error text
        # ("Tunnel connection failed: 403...") never matches the replay
        # error ("OSV replay status 0"). Keep the volatile error in
        # "detail", which the hash canon excludes.
        findings.append({"check": "dependencies", "severity": "info",
                         "title": "OSV lookup unavailable", "target": "osv.dev",
                         "evidence": "OSV API unreachable",
                         "detail": f"{type(e).__name__}: {e}"[:200],
                         "why": "Network/API error.",
                         "fix": "Retry later."})
    return findings

def parse_package_json(text):
    pkgs = []
    try:
        data = json.loads(text)
        for section in ("dependencies", "devDependencies"):
            for name, ver in (data.get(section) or {}).items():
                pkgs.append((name, re.sub(r"^[\^~>=< ]+", "", str(ver)), "npm"))
    except Exception:
        pass
    return pkgs

def parse_requirements(text):
    pkgs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+!-]+)", line)
        if m:
            pkgs.append((m.group(1), m.group(2), "PyPI"))
    return pkgs

def _split_set_cookies(raw):
    """Split a (possibly joined) Set-Cookie header into individual cookies.

    Duplicate Set-Cookie headers arrive joined with ", " (dict transport);
    a naive substring search over the joined string lets one cookie's
    flags mask another cookie's missing flags. Split on ", " followed by
    a cookie-name token and '=' (expires dates contain ", " too, but are
    followed by a day number, not a name= pair).
    """
    return [c.strip() for c in
            re.split(r",\s*(?=[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)", raw) if c.strip()]


def _session_like_cookie(name):
    """Session/auth cookie heuristic: HttpOnly/SameSite protect sessions.

    Flagging a theme/preference cookie for missing HttpOnly is noise
    (weak-apps FP) — those flags matter where theft = session theft.
    """
    n = (name or "").lower()
    return (n.startswith(("__host-", "__secure-"))
            or any(t in n for t in ("session", "sess", "auth", "token", "sid",
                                    "jwt", "login", "phpsessid", "jsessionid")))

def check_cookies(url, headers):
    findings = []
    raw = headers.get("Set-Cookie") or headers.get("set-cookie")
    if not raw:
        return findings
    for cookie in _split_set_cookies(raw):
        low = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        attrs = {a.split("=", 1)[0].strip() for a in low.split(";")[1:]}
        session_like = _session_like_cookie(name)
        if "secure" not in attrs and url.startswith("https://"):
            findings.append({"check": "cookies",
                             "severity": "medium" if session_like else "low",
                             "title": f"Cookie '{name}' missing Secure flag", "target": url,
                             "evidence": cookie[:120],
                             "why": "Cookies without Secure can leak over plaintext HTTP.",
                             "fix": "Set Secure on all cookies served over HTTPS."})
        if session_like and "httponly" not in attrs:
            findings.append({"check": "cookies", "severity": "medium",
                             "title": f"Cookie '{name}' missing HttpOnly flag", "target": url,
                             "evidence": cookie[:120],
                             "why": "Script-readable session cookies turn any XSS into session theft.",
                             "fix": "Set HttpOnly on session/auth cookies."})
        if session_like and "samesite" not in attrs:
            findings.append({"check": "cookies", "severity": "low",
                             "title": f"Cookie '{name}' missing SameSite attribute", "target": url,
                             "evidence": cookie[:120],
                             "why": "Missing SameSite on a session cookie weakens CSRF defenses.",
                             "fix": "Set SameSite=Lax (or Strict for auth cookies)."})
        # Cookie-prefix rules (RFC 6265bis): __Host- requires Secure,
        # Path=/, and no Domain; __Secure- requires Secure. Browsers
        # reject violating cookies set over HTTPS — but the prefix also
        # signals intent, and a violating __Host- cookie over HTTP is
        # settable by any subdomain (prefix spoofing).
        lname = name.lower()
        if lname.startswith("__host-"):
            violations = []
            if "secure" not in attrs:
                violations.append("missing Secure")
            if "domain" in attrs:
                violations.append("Domain attribute present")
            path_ok = any(a == "path=/" for a in
                          (p.strip() for p in low.split(";")[1:]))
            if not path_ok:
                violations.append("Path is not /")
            if violations:
                findings.append({"check": "cookies", "severity": "medium",
                                 "title": f"Cookie '{name}' violates __Host- prefix rules",
                                 "target": url, "evidence": cookie[:120],
                                 "why": "__Host- cookies must be Secure, Path=/, and host-only; violations break the prefix's anti-spoofing guarantee (" + ", ".join(violations) + ").",
                                 "fix": "Set Secure; Path=/ and omit Domain on __Host- cookies (and serve them only over HTTPS)."})
        elif lname.startswith("__secure-") and "secure" not in attrs:
            findings.append({"check": "cookies", "severity": "medium",
                             "title": f"Cookie '{name}' violates __Secure- prefix rules",
                             "target": url, "evidence": cookie[:120],
                             "why": "__Secure- cookies must carry the Secure attribute.",
                             "fix": "Add Secure to __Secure- cookies."})
    return findings

def check_cors(url):
    findings = []
    status, headers, _ = http_request(url, headers={"Origin": "https://aegisops-probe.example"}, timeout=6)
    lower = {k.lower(): v for k, v in headers.items()}
    acao = lower.get("access-control-allow-origin", "")
    acac = lower.get("access-control-allow-credentials", "").lower() == "true"
    if acao == "*" and acac:
        findings.append({"check": "cors", "severity": "high",
                         "title": "CORS allows any origin with credentials", "target": url,
                         "evidence": "Access-Control-Allow-Origin: * + Allow-Credentials: true",
                         "why": "Any site can read authenticated responses cross-origin.",
                         "fix": "Reflect only allow-listed origins; never combine * with credentials."})
    elif acao == "https://aegisops-probe.example" and acac:
        findings.append({"check": "cors", "severity": "high",
                         "title": "CORS reflects arbitrary Origin with credentials", "target": url,
                         "evidence": f"Origin reflected: {acao}",
                         "why": "Origin reflection defeats same-origin protection for credentialed reads.",
                         "fix": "Validate Origin against an explicit allow-list before reflecting."})
    elif acao == "*":
        findings.append({"check": "cors", "severity": "low",
                         "title": "CORS allows any origin (*)", "target": url,
                         "evidence": "Access-Control-Allow-Origin: * (no credentials)",
                         "why": "Wildcard CORS without credentials exposes only non-authenticated response data; it is a risk when responses carry per-user data, and expected on truly public APIs.",
                         "fix": "Restrict Access-Control-Allow-Origin to trusted origins unless the API is intentionally public."})
    # Null-origin reflection: sandboxed iframes and file:// pages send
    # Origin: null; reflecting it with credentials lets any sandboxed
    # frame read authenticated responses (classic allowlist-regex bug).
    _s, nheaders, _b = http_request(url, headers={"Origin": "null"}, timeout=6)
    nlower = {k.lower(): v for k, v in nheaders.items()}
    if nlower.get("access-control-allow-origin", "") == "null" and \
            nlower.get("access-control-allow-credentials", "").lower() == "true":
        findings.append({"check": "cors", "severity": "high",
                         "title": "CORS reflects null origin with credentials", "target": url,
                         "evidence": "Origin: null -> Access-Control-Allow-Origin: null + Allow-Credentials: true",
                         "why": "Any sandboxed iframe (which sends Origin: null) can read authenticated responses cross-origin.",
                         "fix": "Never reflect the null origin; validate Origin against an explicit allow-list."})
    return findings

def check_methods(url):
    findings = []
    status, headers, _ = http_request(url, method="OPTIONS", timeout=6)
    lower = {k.lower(): v for k, v in headers.items()}
    allow = lower.get("allow", "")
    risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow.upper()]
    if "TRACE" in risky:
        findings.append({"check": "http-methods", "severity": "medium",
                         "title": "HTTP TRACE method enabled", "target": url,
                         "evidence": f"Allow: {allow}",
                         "why": "TRACE enables cross-site tracing (XST) header reflection.",
                         "fix": "Disable TRACE at the server/proxy layer."})
    others = [m for m in risky if m != "TRACE"]
    if others:
        findings.append({"check": "http-methods", "severity": "low",
                         "title": f"Potentially risky HTTP methods advertised: {', '.join(others)}",
                         "target": url, "evidence": f"Allow: {allow}",
                         "why": "Write methods on read surfaces widen the attack surface.",
                         "fix": "Restrict methods per route; default-deny unused verbs."})
    return findings

def check_directory_listing(base, routes=None):
    findings = []
    base = base.rstrip("/")
    # v11: discovered directory-shaped paths join the conventional list.
    paths = ["/files/", "/static/", "/uploads/"]
    for r in (routes or []):
        p = r["path"]
        if p.endswith("/") and p not in paths:
            paths.append(p)
    for path in paths[:12]:
        status, _, body = http_get(base + path, timeout=5)
        # Structural autoindex proof: an "Index of /<path>" heading for
        # THIS path plus file links — a content page titled "Index of
        # products" is not a listing (weak-apps FP). An empty listing
        # has no file links, so a short body whose heading names the
        # exact requested path also counts.
        heading = re.search(r"Index of\s+(/[^\s<]*)", body or "")
        file_links = re.search(r"<a\s+href=['\"][^'\"]+\.[a-z0-9]{2,5}['\"]", body or "", re.I)
        autoindex = bool(heading and (file_links or (
            heading.group(1).rstrip("/") == path.rstrip("/")
            and len(body or "") < 4096)))
        if status == 200 and (autoindex or "Directory listing" in body):
            findings.append({"check": "directory-listing", "severity": "medium",
                             "title": f"Directory listing exposed: {path}", "target": base + path,
                             "evidence": "Autoindex page served (HTTP 200)",
                             "why": "Listings enumerate files attackers should never see.",
                             "fix": "Disable autoindex; serve explicit routes only."})
    return findings

SECURITY_TXT_FIELDS = ("contact", "expires", "encryption", "acknowledgments",
                       "preferred-languages", "canonical", "policy", "hiring")

def parse_security_txt(body):
    """Parse RFC 9116 fields -> {field: [values]} (lowercased keys)."""
    fields = {}
    for line in (body or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key in SECURITY_TXT_FIELDS:
            fields.setdefault(key, []).append(value.strip())
    return fields

def evaluate_security_txt(base, status, body):
    """Pure security.txt evaluator: presence + RFC 9116 completeness (v10)."""
    if status in (0, 401, 403, 429, 503) or status >= 500:
        return [{"check": "security-txt", "severity": "info",
                 "title": "security.txt posture inconclusive", "target": base,
                 "evidence": f"GET /.well-known/security.txt -> HTTP {status}; existence not proven absent",
                 "why": "A blocked or failed fetch cannot prove a security.txt is absent.",
                 "fix": "Re-run from a network position the site serves normally."}]
    if status != 200 or _looks_like_html(body):
        return [{"check": "security-txt", "severity": "low",
                 "title": "No security.txt disclosure contact", "target": base,
                 "evidence": (f"GET /.well-known/security.txt -> HTTP {status}"
                              + (" (HTML fallback page, no RFC 9116 fields)" if status == 200 else "")),
                 "why": "Researchers cannot reach you; findings go unreported or public.",
                 "fix": "Publish /.well-known/security.txt with a monitored contact (RFC 9116)."}]
    fields = parse_security_txt(body)
    findings = []
    if "contact" not in fields:
        findings.append({"check": "security-txt", "severity": "medium",
                         "title": "security.txt present but has no Contact field",
                         "target": base + "/.well-known/security.txt",
                         "evidence": f"fields present: {sorted(fields) or 'none'}",
                         "why": "RFC 9116 requires Contact; without it the file gives researchers no route to report.",
                         "fix": "Add a monitored Contact: mailto: (or https:) line."})
    expires_values = fields.get("expires", [])
    if not expires_values:
        findings.append({"check": "security-txt", "severity": "low",
                         "title": "security.txt missing Expires field",
                         "target": base + "/.well-known/security.txt",
                         "evidence": "no Expires line (RFC 9116 requires it)",
                         "why": "Without Expires, researchers cannot tell whether the contact is still maintained.",
                         "fix": "Add Expires with a date < 1 year out; calendar the refresh."})
    else:
        raw = expires_values[0]
        parsed = None
        for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                break
            except Exception:
                continue
        if parsed is not None and parsed < datetime.now(timezone.utc):
            findings.append({"check": "security-txt", "severity": "medium",
                             "title": "security.txt Expires date has passed",
                             "target": base + "/.well-known/security.txt",
                             "evidence": f"Expires: {raw}",
                             "why": "An expired security.txt signals an unmaintained disclosure channel; reports may go nowhere.",
                             "fix": "Refresh Expires and verify the contact mailbox is monitored."})
    return findings

def _security_txt_conclusive(status, body):
    """A fetch conclusively shows presence (200 + fields) or absence."""
    if status == 200:
        return bool(parse_security_txt(body)) or _looks_like_html(body)
    return status in (404, 410)

def _looks_like_html(body):
    low = (body or "").lstrip().lower()
    return low.startswith("<!doctype") or low.startswith("<html") or "<html" in low[:512]

def check_security_txt(base):
    base = base.rstrip("/")
    status, _, body = http_get(base + "/.well-known/security.txt", timeout=5)
    if status == 200 and parse_security_txt(body):
        return evaluate_security_txt(base, status, body)
    # Legacy location: many operators publish /security.txt instead of
    # the RFC 9116 well-known path. Absence at one path is not absence.
    legacy_status, _, legacy_body = http_get(base + "/security.txt", timeout=5)
    if legacy_status == 200 and parse_security_txt(legacy_body):
        return evaluate_security_txt(base, legacy_status, legacy_body)
    # Absence is proven only when both fetches conclusively show it
    # (404/410, or a 200 HTML fallback with no RFC 9116 fields). A
    # blocked/failed fetch (0/403/429/503) proves nothing — claiming
    # absence then was 23 FPs in the 50-site evaluation.
    if _security_txt_conclusive(status, body) and _security_txt_conclusive(legacy_status, legacy_body):
        return evaluate_security_txt(base, 404, "")
    return [{"check": "security-txt", "severity": "info",
             "title": "security.txt posture inconclusive",
             "target": base,
             "evidence": (f"GET /.well-known/security.txt -> HTTP {status}; "
                          f"GET /security.txt -> HTTP {legacy_status}; "
                          "existence neither proven nor disproven"),
             "why": "A blocked or failed fetch cannot prove a security.txt is absent.",
             "fix": "Re-run from a network position the site serves normally."}]

REFLECTION_CANARY = "aegisops7f3a<probe>"

def check_reflection(base):
    findings = []
    base = base.rstrip("/")
    from urllib.parse import quote
    for path in ("/search?q=", "/?q=", "/search?query="):
        status, _, body = http_get(base + path + quote(REFLECTION_CANARY), timeout=5)
        if status == 200 and REFLECTION_CANARY in body:
            findings.append({"check": "reflection", "severity": "medium",
                             "title": "User input reflected unescaped (XSS candidate)",
                             "target": base + path.split("?")[0],
                             "evidence": f"Canary {REFLECTION_CANARY} reflected verbatim",
                             "why": "Unescaped reflection is the classic reflected-XSS sink.",
                             "fix": "Context-encode all reflected input; add CSP as defense-in-depth."})
            break
    return findings

def check_open_redirect(base):
    findings = []
    base = base.rstrip("/")
    for path in ("/redirect?next=", "/redirect?url=", "/login?next="):
        status, headers, _ = http_request(base + path + "https://example.com/aegisops-probe",
                                          timeout=5, follow_redirects=False)
        loc = headers.get("Location", "") or headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and "example.com" in loc:
            findings.append({"check": "open-redirect", "severity": "medium",
                             "title": "Open redirect to arbitrary external URL",
                             "target": base + path.split("?")[0],
                             "evidence": f"HTTP {status} Location: {loc}",
                             "why": "Open redirects power phishing and OAuth token theft chains.",
                             "fix": "Allow-list redirect destinations (relative paths only)."})
            break
    return findings

def check_cache_headers(url, headers):
    findings = []
    lower = {k.lower(): v for k, v in headers.items()}
    cc = lower.get("cache-control", "")
    cc_l = cc.lower()
    # Shared caches honor private/no-store: claiming "cacheable" then is a
    # semantic overclaim (50-site adjudication). Only flag responses a
    # shared cache may actually store.
    shared_cacheable = ("public" in cc_l or "max-age" in cc_l) and \
        not any(t in cc_l for t in ("private", "no-store", "no-cache"))
    # Only session-like cookies make a cacheable response sensitive;
    # a theme cookie replay harms no one (weak-apps FP).
    session_cookie = any(_session_like_cookie(c.split("=", 1)[0].strip())
                         for c in _split_set_cookies(lower.get("set-cookie", "")))
    if session_cookie and shared_cacheable:
        findings.append({"check": "cache", "severity": "medium",
                         "title": "Response sets cookies and is shared-cacheable", "target": url,
                         "evidence": f"Cache-Control: {cc} with session Set-Cookie present (no private/no-store)",
                         "why": "Shared caches may store and replay cookie-setting responses to other users.",
                         "fix": "Send Cache-Control: private, no-store on cookie-setting responses."})
    return findings

# ---------------------------------------------------------------------------
# v8 detectors — each maps to a studied technique class (see
# V8-STRENGTHENING-REPORT.md): cache-key weakness (Kettle), BAC/IDOR ladder,
# spurious state transitions, race/idempotency, SSRF guard fail-open,
# template injection, incomplete-fix sibling sweep.
# ---------------------------------------------------------------------------

def http_send(url, method="POST", data=None, headers=None, timeout=8):
    """Request with a body. Returns (status, headers dict, body)."""
    hdrs = {"User-Agent": "AegisOps-Agent/1.0"}
    if headers:
        hdrs.update(headers)
    body = None
    if data is not None:
        body = data.encode() if isinstance(data, str) else data
    replayed = _replay_lookup(method, url, body or b"", hdrs)
    if replayed is not None:
        return replayed
    _throttle(url)
    req = urllib.request.Request(url, headers=hdrs, method=method, data=body)
    try:
        r, unverified = _open_with_tls_retry(req, timeout)
        with r:
            resp_body = r.read(65536).decode("utf-8", "replace")
            rec_hdrs = dict(hdrs)
            if unverified:
                rec_hdrs[TLS_UNVERIFIED_MARKER] = "certificate verification failed; retried unverified"
            _record(method, url, rec_hdrs, body or b"", r.status, _headers_dict(r.headers), resp_body)
            return r.status, _headers_dict(r.headers), resp_body
    except urllib.error.HTTPError as e:
        resp_body = e.read(65536).decode("utf-8", "replace") if e.fp else ""
        _record(method, url, hdrs, body or b"", e.code, _headers_dict(e.headers), resp_body)
        return e.code, _headers_dict(e.headers), resp_body
    except Exception as e:
        _record(method, url, hdrs, body or b"", 0, {}, f"error: {e}")
        return 0, {}, f"error: {e}"

POISON_HOST = "aegisops-poison.example"

def check_cache_key(base):
    """Unkeyed-header reflection + missing Vary on cacheable responses.

    A response that reflects X-Forwarded-Host while being publicly cacheable
    without Vary is the classic web-cache-poisoning surface: the first
    poisoned response is stored and served to everyone.
    """
    findings = []
    base = base.rstrip("/")
    status, headers, body = http_request(
        base + "/", headers={"X-Forwarded-Host": POISON_HOST}, timeout=6)
    lower = {k.lower(): v for k, v in headers.items()}
    cc = lower.get("cache-control", "")
    vary = lower.get("vary", "")
    cc_l = cc.lower()
    cacheable = ("public" in cc_l or "max-age" in cc_l) and \
        not any(t in cc_l for t in ("private", "no-store", "no-cache"))
    vary_l = vary.lower()
    # Vary: X-Forwarded-Host (or *) means the cache keys on the reflected
    # header — the poisoned variant is stored per-host, not served to all.
    vary_keys_host = "x-forwarded-host" in vary_l or "*" in vary_l
    if status == 200 and POISON_HOST in body and cacheable and not vary_keys_host:
        findings.append({"check": "cache-key", "severity": "high",
                         "title": "Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning)",
                         "target": base + "/",
                         "evidence": f"X-Forwarded-Host: {POISON_HOST} reflected in body; Cache-Control: {cc}; Vary: {vary or '(absent)'}",
                         "why": "Attacker-controlled host is baked into a shared-cacheable page; one poisoned response is served to all visitors (stored XSS / redirect / defacement at scale).",
                         "fix": "Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public."})
    session_cookie = any(_session_like_cookie(c.split("=", 1)[0].strip())
                         for c in _split_set_cookies(lower.get("set-cookie", "")))
    if cacheable and session_cookie and "cookie" not in vary.lower():
        findings.append({"check": "cache-key", "severity": "medium",
                         "title": "Cacheable response sets cookies without Vary: Cookie",
                         "target": base + "/",
                         "evidence": f"Cache-Control: {cc}; Set-Cookie present; Vary: {vary or '(absent)'}",
                         "why": "Shared caches may store a personalized response and replay it (with its session cookie) to other users.",
                         "fix": "Send Cache-Control: private, no-store on cookie-setting responses, or Vary: Cookie where caching is required."})
    return findings

def check_idor_bac(base):
    """Broken access control / IDOR matrix: sequential objects, no auth.

    Climbs the BAC ladder: reach (two enumerable objects) -> verb (write
    probe) -> object value (PII in body). A write that is not refused with
    401/403 escalates severity.
    """
    findings = []
    base = base.rstrip("/")
    bodies = {}
    for oid in (1001, 1002):
        status, _, body = http_get(f"{base}/api/orders/{oid}", timeout=5)
        if status == 200 and body:
            bodies[oid] = body
    if len(bodies) == 2 and bodies[1001] != bodies[1002]:
        # Sensitivity evidence: email-shaped PII, not a bare "@" (public
        # catalogs are enumerable by design — weak-apps FP).
        pii = any(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", b) for b in bodies.values())
        wstatus, _, _ = http_send(f"{base}/api/orders/1001", method="PUT",
                                  data="{}", headers={"Content-Type": "application/json"},
                                  timeout=5)
        # Writable means the write was ACCEPTED (200/201/204); a 405
        # "method not allowed" is a refusal, not a write (weak-apps FP).
        write_open = wstatus in (200, 201, 204)
        if not pii and not write_open:
            return []  # enumerable public objects: not an IDOR finding
        sev = "critical" if (write_open and pii) else "high"
        findings.append({"check": "idor-bac", "severity": sev,
                         "title": "Unauthenticated IDOR: sequential order objects readable"
                                  + (" and writable" if write_open else ""),
                         "target": base + "/api/orders/{id}",
                         "evidence": "GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies"
                                     + (" containing email PII" if pii else "")
                                     + f"; PUT /api/orders/1001 -> HTTP {wstatus}",
                         "why": "Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.",
                         "fix": "Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control."})
    return findings

def _idempotent_marker(body):
    """True when a 200 response says 'already done' (safe replay)."""
    low = (body or "").lower()
    return ("idempotent" in low or "already_paid" in low or "already paid" in low
            or "already_redeemed" in low or "already redeemed" in low
            or '"ok": false' in low or '"ok":false' in low)

def check_state_transitions(base):
    """Spurious state-transition probe: illegal lifecycle moves must be refused.

    Creates an order, ships it, then tries to cancel it and to pay twice.
    A correct state machine answers 409; a missing transition guard answers 200.
    """
    findings = []
    base = base.rstrip("/")
    status, _, body = http_send(base + "/api/orders", method="POST",
                                data=json.dumps({"item": "book", "qty": 1}),
                                headers={"Content-Type": "application/json"}, timeout=5)
    if status not in (200, 201):
        return findings
    try:
        oid = json.loads(body)["id"]
    except Exception:
        return findings
    http_send(f"{base}/api/orders/{oid}/ship", method="POST", data="{}", timeout=5)
    cstatus, _, _ = http_send(f"{base}/api/orders/{oid}/cancel", method="POST", data="{}", timeout=5)
    if cstatus == 200:
        findings.append({"check": "state-machine", "severity": "high",
                         "title": "Spurious state transition: shipped order can be cancelled",
                         "target": f"{base}/api/orders/{{id}}/cancel",
                         "evidence": f"order {oid}: ship -> 200, then cancel -> 200 (expected 409)",
                         "why": "Illegal lifecycle transitions enable refund-after-delivery and inventory/accounting corruption.",
                         "fix": "Enforce an explicit transition table server-side; reject out-of-order transitions with 409."})
    p1, _, pb1 = http_send(f"{base}/api/orders/{oid}/pay", method="POST", data="{}", timeout=5)
    p2, _, pb2 = http_send(f"{base}/api/orders/{oid}/pay", method="POST", data="{}", timeout=5)
    # Idempotent replay (same charge id / replay marker) is correct
    # behavior, not a double charge (weak-apps FP).
    def _charge_id(body):
        try:
            doc = json.loads(body)
        except Exception:
            return None
        if isinstance(doc, dict):
            for k in ("charge_id", "chargeId", "transaction_id", "payment_id"):
                if doc.get(k):
                    return doc[k]
        return None
    same_charge = _charge_id(pb1) is not None and _charge_id(pb1) == _charge_id(pb2)
    if p1 == 200 and p2 == 200 and not same_charge and not _idempotent_marker(pb2):
        findings.append({"check": "state-machine", "severity": "high",
                         "title": "Double payment accepted (no idempotency on pay transition)",
                         "target": f"{base}/api/orders/{{id}}/pay",
                         "evidence": f"order {oid}: pay -> 200 twice (expected second 409)",
                         "why": "Retries and double-submits double-charge customers; payment transitions must be idempotent.",
                         "fix": "Make pay idempotent: transition guard (paid is terminal) plus Idempotency-Key support."})
    nstatus, _, _ = http_send(base + "/api/orders", method="POST",
                              data=json.dumps({"item": "book", "qty": -5}),
                              headers={"Content-Type": "application/json"}, timeout=5)
    if nstatus in (200, 201):
        findings.append({"check": "state-machine", "severity": "medium",
                         "title": "Negative quantity accepted on order creation",
                         "target": base + "/api/orders",
                         "evidence": "POST /api/orders {qty: -5} -> success (expected 400)",
                         "why": "Negative quantities invert totals and can mint credit/refunds in downstream math.",
                         "fix": "Validate qty > 0 server-side on every order-mutating path."})
    return findings

def check_idempotency_race(base):
    """Single-use coupon race: N concurrent redemptions, only one may win."""
    import threading, time
    base = base.rstrip("/")
    # Fresh single-use code per CALL (process counter): repeated live runs
    # in one process must never reuse a consumed code. Deterministic
    # replay does not rebuild the code — it consumes the recorded redeem
    # exchanges grouped by body hash (see replay branch below).
    global _RACE_COUNTER
    _RACE_COUNTER += 1
    seed_part = _SEED if _SEED is not None else int(time.time() * 1000) % 100000000
    base_code = f"RACE10-{seed_part}-{_RACE_COUNTER}"
    wins = 0
    # Three rounds (fresh code each): one staggered round under load
    # must not hide a real check-then-act race. Sockets are PRE-CONNECTED
    # and released on a barrier, so connection setup cannot stagger the
    # burst (the technique race harnesses like Turbo Intruder use).
    # Under deterministic replay, recorded responses answer instead.
    from urllib.parse import urlparse as _up
    parsed = _up(base)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    for round_no in range(3):
        code = base_code if round_no == 0 else base_code + "bc"[round_no - 1]
        body = json.dumps({"code": code})
        url = base + "/api/coupons/redeem"
        hdrs = {"User-Agent": "AegisOps-Agent/1.0", "Content-Type": "application/json"}
        results = []
        if _REPLAY is not None:
            # Replay: consume the recorded redeem exchanges grouped by
            # request-body hash (one group per race round). The live code
            # carries a per-call counter, so replay must not rebuild it.
            for key, queue in list(_REPLAY.items()):
                if key[0] == "POST" and key[1] == url and queue:
                    wins = max(wins, sum(1 for rec in queue
                                         if rec.get("status") == 200
                                         and not _idempotent_marker(rec.get("response_body"))))
                    queue.clear()
            break
        socks = []
        try:
            # v14: pre-connected race sockets dial the policy-pinned IP
            # (Host header below still names the target host). A policy
            # refusal leaves socks empty and the http_send fallback —
            # equally policy-bound — reports status 0.
            dial_host = str(_netpolicy.validate_url(url, get_netpolicy()).pinned_ip)
            for _ in range(8):
                s = socket.create_connection((dial_host, port), timeout=6)
                s.settimeout(6)
                socks.append(s)
        except Exception:
            for s in socks:
                s.close()
            socks = []
        if len(socks) == 8:
            barrier = threading.Barrier(8)
            shared_records = []
            def redeem(sock):
                barrier.wait(timeout=10)
                req = (f"POST /api/coupons/redeem HTTP/1.1\r\nHost: {host}:{port}\r\n"
                       f"User-Agent: AegisOps-Agent/1.0\r\nContent-Type: application/json\r\n"
                       f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}")
                status = 0
                resp = b""
                try:
                    sock.sendall(req.encode())
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        resp += chunk
                    m = re.match(rb"HTTP/1\.\d (\d+)", resp)
                    status = int(m.group(1)) if m else 0
                except Exception:
                    status = 0
                finally:
                    sock.close()
                resp_body = resp.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace")
                results.append((status, resp_body))
                with recording_into(shared_records):
                    _record("POST", url, hdrs, body.encode(), status, {},
                            resp_body[:500])
            threads = [threading.Thread(target=redeem, args=(s,)) for s in socks]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=12)
            extend_current_recording(shared_records)
        else:
            # Fallback: plain concurrent sends (non-loopback or connect issues).
            barrier = threading.Barrier(8)
            shared_records = []
            def redeem_http():
                barrier.wait(timeout=10)
                with recording_into(shared_records):
                    s, _, rb = http_send(url, method="POST", data=body,
                                         headers={"Content-Type": "application/json"}, timeout=6)
                results.append((s, rb))
            threads = [threading.Thread(target=redeem_http) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=12)
            extend_current_recording(shared_records)
        # A 200 carrying an idempotent-replay marker is a safe refusal
        # in disguise, not a second spend (weak-apps FP).
        wins = max(wins, sum(1 for st, bd in results
                             if st == 200 and not _idempotent_marker(bd)))
        if wins > 1:
            break
    if wins > 1:
        return [{"check": "race", "severity": "high",
                 "title": f"Race condition: single-use coupon redeemed {wins} times concurrently",
                 "target": base + "/api/coupons/redeem",
                 "evidence": f"8 concurrent redeems -> {wins} x HTTP 200 (expected exactly 1)",
                 "why": "Check-then-act without atomicity lets one single-use coupon (or balance, or seat) be spent many times.",
                 "fix": "Redeem atomically (conditional UPDATE ... WHERE used=0, or a lock/unique constraint); verify with a concurrent retest."}]
    return []

SSRF_CANARY = "AEGISOPS-INTERNAL-CANARY"

def check_ssrf_surface(base):
    """SSRF guard probe: URL-fetch endpoints must refuse internal targets.

    Tests the parser-pair differential (literal IP vs hostname spelling) and
    fails only on canary read-back, never on status codes alone.
    """
    findings = []
    base = base.rstrip("/")
    from urllib.parse import urlparse, quote
    parsed = urlparse(base)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    hits = []
    for spelling in (f"http://127.0.0.1:{port}/internal-canary",
                     f"http://localhost:{port}/internal-canary"):
        status, _, body = http_get(base + "/fetch?url=" + quote(spelling, safe=""), timeout=6)
        if status == 200 and SSRF_CANARY in body:
            hits.append(spelling)
    if hits:
        findings.append({"check": "ssrf", "severity": "critical",
                         "title": "SSRF: URL-fetch endpoint reads internal service (guard fail-open)",
                         "target": base + "/fetch?url=",
                         "evidence": f"internal canary returned via {'; '.join(hits)}",
                         "why": "Server-side fetch of attacker URLs reaches loopback/internal services and cloud metadata; read-back turns SSRF into credential theft.",
                         "fix": "Resolve the host, refuse private/loopback/link-local results (all spellings), pin the vetted IP for the connection, re-validate redirects, and fail closed on resolver errors."})
    return findings

def check_template_injection(base):
    """Server-side template injection: differential arithmetic proof.

    A static "49" in page content (theme CSS, product counts) must not
    fire (weak-apps FP): the benign baseline must lack the products,
    {{7*7}} must render 49 AND {{8*8}} must render 64, with neither
    payload reflected literally.
    """
    findings = []
    base = base.rstrip("/")
    from urllib.parse import quote
    _bs, _bh, baseline = http_get(base + "/greet?name=aegisops-baseline", timeout=5)
    for open_tok, close_tok in (("{{", "}}"), ("${", "}")):
        p49 = f"{open_tok}7*7{close_tok}"
        p64 = f"{open_tok}8*8{close_tok}"
        s1, _h1, b1 = http_get(base + "/greet?name=" + quote(p49), timeout=5)
        if not (s1 == 200 and "49" in b1 and p49 not in b1 and "49" not in baseline):
            continue
        s2, _h2, b2 = http_get(base + "/greet?name=" + quote(p64), timeout=5)
        if s2 == 200 and "64" in b2 and p64 not in b2 and "64" not in baseline:
            findings.append({"check": "template-injection", "severity": "high",
                             "title": "Server-side template injection (expression evaluated)",
                             "target": base + "/greet?name=",
                             "evidence": f"{p49} rendered as 49 and {p64} rendered as 64 (benign baseline has neither)",
                             "why": "Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.",
                             "fix": "Never render user input as a template; pass it as data with autoescaping on."})
            break
    return findings

def check_sibling_sweep(base):
    """Incomplete-fix sibling sweep (B0 vs M): the guarded path may hold while
    a sibling spelling of the same invariant does not."""
    findings = []
    base = base.rstrip("/")
    b0_status, _, _ = http_get(base + "/admin", timeout=5)
    if b0_status in (401, 403):
        for sibling in ("/admin/", "/Admin", "/admin%2f"):
            s, _, body = http_get(base + sibling, timeout=5)
            # Privileged-content markers, not the word "Admin": a sign-in
            # form at /admin/ is not a bypass (weak-apps FP).
            low = body.lower()
            privileged = ("admin console" in low or "admin dashboard" in low
                          or "demo admin" in low)
            login_form = ('type="password"' in low or "type='password'" in low
                          or "sign in" in low and "password" in low)
            if s == 200 and privileged and not login_form:
                findings.append({"check": "sibling-sweep", "severity": "high",
                                 "title": f"Incomplete-fix sibling: {sibling} bypasses /admin guard",
                                 "target": base + sibling,
                                 "evidence": f"GET /admin -> {b0_status} (guard holds) but GET {sibling} -> 200 admin page",
                                 "why": "The fix covered one spelling of the route; sibling spellings reach the same privileged surface.",
                                 "fix": "Canonicalize paths before authorization and guard the route family, not one literal string; retest siblings."})
                break
    s, headers, _ = http_request(base + "/go?next=//example.com/aegisops-probe",
                                 timeout=5, follow_redirects=False)
    loc = headers.get("Location", "") or headers.get("location", "")
    # Parse the Location: a relative path merely containing the string
    # "example.com" is not an external redirect (weak-apps FP).
    from urllib.parse import urlparse as _up_loc
    loc_host = _up_loc(loc).hostname or ""
    if s in (301, 302, 303, 307, 308) and loc_host == "example.com":
        findings.append({"check": "sibling-sweep", "severity": "medium",
                         "title": "Redirect guard sibling: protocol-relative // URL bypasses prefix check",
                         "target": base + "/go?next=",
                         "evidence": f"GET /go?next=//example.com/... -> HTTP {s} Location: {loc}",
                         "why": "Prefix checks that block 'http' miss protocol-relative URLs, reopening the open redirect the guard was meant to close.",
                         "fix": "Parse and allow-list redirect targets (relative paths only); reject // and backslash spellings."})
    return findings

# ---------------------------------------------------------------------------
# v9 detectors — JWT alg confusion, path traversal, mass assignment,
# object-injection (parse-only model), GraphQL introspection, reset-link
# host-header poisoning. Same contract as v8: fire on the weak target on
# canary/evidence read-back, stay silent on the fixed target.
# ---------------------------------------------------------------------------

def _b64url(obj):
    import base64
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def _jwt_admin_markers(body):
    """Parsed admin evidence: role==admin / is_admin / secret field.

    Substring '"admin"' fires on public profiles that merely mention a
    required role (weak-apps FP) — parse the JSON instead.
    """
    try:
        doc = json.loads(body)
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    return (doc.get("role") == "admin" or doc.get("is_admin") is True
            or "secret" in doc)

def check_jwt_none(base):
    """JWT alg=none: an unsigned token must never authenticate as admin.

    Differential: a role=user control token must NOT yield the same
    admin markers (a public profile mentioning 'admin' is not a bypass).
    """
    base = base.rstrip("/")
    attack = _b64url({"alg": "none", "typ": "JWT"}) + "." + \
        _b64url({"sub": "aegisops-probe", "role": "admin"}) + "."
    status, _, body = http_request(base + "/api/profile",
                                   headers={"Authorization": f"Bearer {attack}"}, timeout=5)
    if status != 200 or not _jwt_admin_markers(body):
        return []
    control = _b64url({"alg": "none", "typ": "JWT"}) + "." + \
        _b64url({"sub": "aegisops-probe", "role": "user"}) + "."
    cstatus, _ch, cbody = http_request(base + "/api/profile",
                                       headers={"Authorization": f"Bearer {control}"}, timeout=5)
    if cstatus == 200 and _jwt_admin_markers(cbody):
        return []  # admin markers are public content, not auth bypass
    return [{"check": "jwt-none", "severity": "critical",
             "title": "JWT alg=none accepted: unsigned token authenticates as admin",
             "target": base + "/api/profile",
             "evidence": f"alg=none token (role=admin) -> HTTP 200 {body[:120]}; role=user control -> HTTP {cstatus} without admin markers",
             "why": "If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.",
             "fix": "Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures."}]

def _jwt_hs256(header, payload, key):
    """Build an HS256 JWT (probe construction only; no verification)."""
    import base64, hashlib, hmac as _hmac
    h = _b64url(header)
    p = _b64url(payload)
    sig = _hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest()
    s = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{h}.{p}.{s}"

def check_jwt_kid(base):
    """JWT kid path traversal: key selection must never follow kid.

    Distinguishes the kid bug from 'signature never verified' (the
    jwt-none finding): a wrong-key token with a normal kid must be
    REJECTED while a traversal kid (../../dev/null) signed with the
    empty key is ACCEPTED as admin. If both are accepted, signatures
    are simply not verified and this probe stays silent.
    """
    base = base.rstrip("/")
    endpoint = base + "/api/profile2"
    payload = {"sub": "aegisops-probe", "role": "admin"}
    control = _jwt_hs256({"alg": "HS256", "typ": "JWT", "kid": "key1"},
                         payload, b"aegisops-wrong-key")
    cstatus, _ch, _cb = http_request(endpoint,
                                     headers={"Authorization": f"Bearer {control}"},
                                     timeout=5)
    if cstatus not in (401, 403):
        return []  # endpoint absent, or signatures not verified at all
    for kid in ("../../dev/null", "/dev/null"):
        attack = _jwt_hs256({"alg": "HS256", "typ": "JWT", "kid": kid},
                            payload, b"")
        status, _h, body = http_request(endpoint,
                                        headers={"Authorization": f"Bearer {attack}"},
                                        timeout=5)
        if status == 200 and _jwt_admin_markers(body):
            return [{"check": "jwt-kid", "severity": "critical",
                     "title": "JWT kid path traversal: empty-key token authenticates as admin",
                     "target": endpoint,
                     "evidence": (f"control kid=key1 wrong-key -> HTTP {cstatus}; "
                                  f"kid={kid} signed with empty key -> HTTP 200 {body[:120]}"),
                     "why": "When the verifier loads key material by the token's kid header, a traversal kid resolves to an attacker-known key (empty file), so anyone forges admin tokens.",
                     "fix": "Ignore kid for key selection or resolve it against a strict server-side allow-list of key ids; never use kid as a filesystem path."}]
    return []

def check_user_enumeration(base, auth=None):
    """Login user enumeration: known vs unknown user must be indistinguishable.

    Sends one wrong-password login for a known username and one for a
    nonexistent username. Fires only when both are client errors (not
    rate-limit/lockout noise) yet the responses differ in status or
    body — the classic 'user not found' vs 'wrong password' leak.
    """
    base = base.rstrip("/")
    auth = auth or {}
    login_path = auth.get("login_path", "/login")
    unknown_user = "aegisops-nonexistent-user"
    wrong = "aegisops-wrong-password-probe"
    # Known-user candidates: the configured test account when auth is
    # provided; otherwise a short list of common usernames (one attempt
    # each — enumeration probing, not credential stuffing).
    if auth.get("username"):
        candidates = [auth["username"]]
    else:
        candidates = ["admin", "administrator", "root", "user", "test", "demo"]
    us, _uh, ub = http_send(base + login_path, method="POST",
                            data=json.dumps({"username": unknown_user, "password": wrong}),
                            headers={"Content-Type": "application/json"}, timeout=6)
    if us in (0, 429, 423) or not (400 <= us < 500):
        return []  # transport failure, throttling, or odd baseline: inconclusive
    def _norm(body):
        return re.sub(r"\s+", " ", (body or "").strip().lower())
    for known_user in candidates:
        ks, _kh, kb = http_send(base + login_path, method="POST",
                                data=json.dumps({"username": known_user, "password": wrong}),
                                headers={"Content-Type": "application/json"}, timeout=6)
        if ks in (0, 429, 423):
            return []  # throttling mid-probe: inconclusive, never claimed
        if not (400 <= ks < 500):
            continue
        if ks != us or _norm(kb) != _norm(ub):
            return [{"check": "user-enumeration", "severity": "medium",
                     "title": "Login user enumeration: known and unknown users get different errors",
                     "target": base + login_path,
                     "evidence": (f"known user '{known_user}' wrong password -> HTTP {ks} {kb[:100]!r}; "
                                  f"unknown user -> HTTP {us} {ub[:100]!r}"),
                     "why": "Distinct login errors let attackers harvest valid usernames before password spraying, turning a blind attack into a targeted one.",
                     "fix": "Return one generic 'invalid credentials' response (same status, body, and timing) for unknown users and wrong passwords alike."}]
    return []

def evaluate_https_redirect(status, headers, https_url):
    """Pure evaluator: the HTTP twin of an HTTPS site must redirect to HTTPS."""
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    location = lower.get("location", "")
    from urllib.parse import urlparse as _up
    host = _up(https_url).hostname or ""
    if status in (301, 302, 307, 308):
        loc = _up(location)
        if loc.scheme == "https" and (not loc.hostname or loc.hostname == host):
            return []
        return [{"check": "https-redirect", "severity": "medium",
                 "title": "HTTP version does not redirect to HTTPS",
                 "target": https_url,
                 "evidence": f"HTTP GET -> {status} Location: {location[:140]}",
                 "why": "Cleartext HTTP entry points let network attackers strip or tamper with the first request before TLS ever starts.",
                 "fix": "Redirect all HTTP requests to the HTTPS origin (301) and add HSTS with includeSubDomains."}]
    if status == 200:
        return [{"check": "https-redirect", "severity": "medium",
                 "title": "Site serves content over HTTP without redirecting to HTTPS",
                 "target": https_url,
                 "evidence": "HTTP GET -> 200 (content served over cleartext)",
                 "why": "Serving the app over HTTP exposes sessions and data to network attackers and defeats TLS on the HTTPS origin.",
                 "fix": "Redirect all HTTP requests to the HTTPS origin (301) and add HSTS with includeSubDomains."}]
    return []  # 0/4xx/5xx: inconclusive, never claimed

def check_https_redirect(url):
    """HTTPS targets: the plain-HTTP twin must bounce to HTTPS (one GET)."""
    if not url.startswith("https://"):
        return []
    from urllib.parse import urlparse as _up
    parsed = _up(url)
    host = parsed.hostname or ""
    if not host:
        return []
    port = parsed.port
    if port in (None, 443):
        http_url = f"http://{host}/"
    else:
        http_url = f"http://{host}:{port}/"
    status, headers, _body = http_request(http_url, timeout=6, follow_redirects=False)
    return evaluate_https_redirect(status, headers, url)

TRAVERSAL_CANARY = "AEGISOPS-TRAVERSAL-CANARY"

def check_path_traversal(base):
    """Path traversal: file endpoints must not escape the public root."""
    base = base.rstrip("/")
    from urllib.parse import quote
    ctrl_status, _, _ = http_get(base + "/files?name=public.txt", timeout=5)
    hits = []
    for payload in ("../secret.txt", "..%2fsecret.txt", "....//secret.txt"):
        status, _, body = http_get(base + "/files?name=" + quote(payload, safe="%"), timeout=5)
        if status == 200 and TRAVERSAL_CANARY in body:
            hits.append(payload)
    if hits:
        return [{"check": "path-traversal", "severity": "high",
                 "title": "Path traversal: file endpoint escapes public root (secret read)",
                 "target": base + "/files?name=",
                 "evidence": f"control public.txt -> HTTP {ctrl_status}; traversal canary returned via {'; '.join(hits)}",
                 "why": "Uncanonicalized file paths read arbitrary files (config, credentials, source) outside the web root.",
                 "fix": "Canonicalize the resolved path and require it to stay under the public root; serve an allowlist of basenames; reject .. and encoded separators."}]
    return []

def _profile_is_admin(body):
    try:
        doc = json.loads(body)
    except Exception:
        return False
    return isinstance(doc, dict) and (doc.get("role") == "admin"
                                      or doc.get("is_admin") is True)

def check_mass_assignment(base):
    """Mass assignment: privileged fields must not PERSIST on the record.

    An echo-only response (weak-apps FP) reflects the payload without
    storing it; proof requires a read-back showing role=admin persisted.
    When no read-back route exists, the finding is downgraded and the
    evidence says persistence is unverified.
    """
    base = base.rstrip("/")
    payload = json.dumps({"name": "aegisops-probe", "role": "admin", "is_admin": True})
    status, _, body = http_send(base + "/api/profile/update", method="POST",
                                data=payload,
                                headers={"Content-Type": "application/json"}, timeout=5)
    if status != 200 or not _profile_is_admin(body):
        return []
    gstatus, _gh, gbody = http_get(base + "/api/profile/me", timeout=5)
    if gstatus == 200:
        if not _profile_is_admin(gbody):
            return []  # echo without persistence: not exploitable
        return [{"check": "mass-assignment", "severity": "high",
                 "title": "Mass assignment: profile update accepts privileged role fields",
                 "target": base + "/api/profile/update",
                 "evidence": f"POST {{name, role:admin, is_admin:true}} -> HTTP 200; read-back GET /api/profile/me confirms role=admin persisted: {gbody[:120]}",
                 "why": "Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.",
                 "fix": "Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths."}]
    return [{"check": "mass-assignment", "severity": "medium",
             "title": "Mass assignment: profile update accepts privileged role fields (persistence unverified)",
             "target": base + "/api/profile/update",
             "evidence": f"POST {{name, role:admin, is_admin:true}} -> HTTP 200 {body[:120]}; no read-back route (GET /api/profile/me -> {gstatus}), persistence unverified",
             "why": "Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.",
             "fix": "Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths."}]

OBJECT_INJECTION_CANARY = "AEGISOPS-OBJECT-INJECTION-CANARY"

def check_object_injection(base):
    """Object-injection surface: serialized object payloads must be refused.

    Sends a PHP-serialize-style object payload naming a gadget class. The
    demo target models the classic magic-method side effect with a canary
    (parse-only; nothing is instantiated). A safe endpoint rejects object
    payloads outright.
    """
    base = base.rstrip("/")
    benign = 'a:1:{s:4:"name";s:3:"bob";}'
    bstatus, _, bbody = http_send(base + "/api/import-profile", method="POST",
                                  data=json.dumps({"data": benign}),
                                  headers={"Content-Type": "application/json"}, timeout=5)
    payload = 'O:11:"AdminExport":1:{s:3:"cmd";s:6:"canary";}'
    status, _, body = http_send(base + "/api/import-profile", method="POST",
                                data=json.dumps({"data": payload}),
                                headers={"Content-Type": "application/json"}, timeout=5)
    if status == 200 and OBJECT_INJECTION_CANARY in body:
        return [{"check": "object-injection", "severity": "high",
                 "title": "Object injection: serialized gadget object reaches wakeup hook",
                 "target": base + "/api/import-profile",
                 "evidence": f"benign array import -> HTTP {bstatus} (no canary); O:11:\"AdminExport\" payload -> HTTP 200 with {OBJECT_INJECTION_CANARY}",
                 "why": "Deserializing attacker-controlled objects triggers magic methods (__wakeup/__unserialize) in gadget classes — property-oriented programming to file write or code execution.",
                 "fix": "Never deserialize untrusted serialized objects; accept JSON with a strict schema, and sign any serialized state that must round-trip."}]
    return []

def check_graphql_introspection(base):
    """GraphQL introspection must be disabled in production."""
    base = base.rstrip("/")
    query = "{__schema{types{name}}}"
    status, _, body = http_send(base + "/graphql", method="POST",
                                data=json.dumps({"query": query}),
                                headers={"Content-Type": "application/json"}, timeout=5)
    # Structural proof: parse JSON and require data.__schema.types —
    # substring matches fire on error pages that merely mention the words.
    types = None
    if status == 200:
        try:
            doc = json.loads(body)
            types = doc.get("data", {}).get("__schema", {}).get("types")
        except Exception:
            types = None
    if isinstance(types, list) and types:
        type_names = [t.get("name", "") for t in types if isinstance(t, dict)]
        sensitive = any("admin" in n.lower() or "passwordreset" in n.lower()
                        for n in type_names)
        return [{"check": "graphql-introspection",
                 "severity": "high" if sensitive else "medium",
                 "title": "GraphQL introspection enabled (full schema disclosed)",
                 "target": base + "/graphql",
                 "evidence": f"introspection query -> HTTP 200 schema types {body[:160]}",
                 "why": "Introspection hands attackers the complete API map — every type, mutation and admin surface — turning blind probing into targeted exploitation.",
                 "fix": "Disable introspection in production (or gate it behind admin auth); keep a persisted-query allowlist for public clients."}]
    return []

RESET_POISON_HOST = "aegisops-poison.example"

def check_reset_host_poisoning(base):
    """Password-reset links must use the canonical host, never request headers."""
    base = base.rstrip("/")
    status, _, body = http_send(base + "/api/password-reset", method="POST",
                                data=json.dumps({"email": "victim@example.com"}),
                                headers={"Content-Type": "application/json",
                                         "X-Forwarded-Host": RESET_POISON_HOST},
                                timeout=5)
    if status == 200 and RESET_POISON_HOST in body:
        return [{"check": "reset-poisoning", "severity": "high",
                 "title": "Password-reset host-header poisoning (reset link uses attacker host)",
                 "target": base + "/api/password-reset",
                 "evidence": f"X-Forwarded-Host: {RESET_POISON_HOST} -> reset link {body[:160]}",
                 "why": "Victims receive genuine reset emails whose links point at the attacker's host; one click leaks the reset token and the account.",
                 "fix": "Build reset links from a configured canonical base URL; ignore Host/X-Forwarded-Host for link generation (or allow-list it at a trusted proxy)."}]
    return []

# ---------------------------------------------------------------------------
# v10 detectors — monitoring signals (A09), robots disclosure, source-map
# exposure, OpenAPI schema exposure, verbose-error disclosure, and the
# scope-gated authenticated probe pack (login flow, session lifecycle,
# horizontal authz boundary, login rate limiting).
# ---------------------------------------------------------------------------

CORRELATION_HEADERS = ("x-request-id", "x-correlation-id", "request-id",
                       "x-amzn-requestid", "cf-ray")

def evaluate_monitoring(url, headers, metrics_status, metrics_body):
    """Pure A09 evaluator: observable logging/monitoring readiness signals.

    A09 (Security Logging and Monitoring Failures) is not directly visible
    black-box; these are the honest external proxies: request-correlation
    ids (without them, logs cannot be stitched across services) and
    unauthenticated monitoring-data exposure.
    """
    findings = []
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    if not any(h in lower for h in CORRELATION_HEADERS):
        findings.append({"check": "monitoring", "severity": "low",
                         "title": "Responses carry no request-correlation id",
                         "target": url,
                         "evidence": "no X-Request-Id / X-Correlation-Id (or equivalent) response header",
                         "why": "Without correlation ids, request logs cannot be stitched across services — incident investigation and audit trails break (OWASP A09).",
                         "fix": "Emit a per-request correlation id header and log it at every hop."})
    if metrics_status == 200 and metrics_body and (
            "http_requests_total" in metrics_body or "process_" in metrics_body
            or "# HELP" in metrics_body):
        findings.append({"check": "monitoring", "severity": "medium",
                         "title": "Monitoring metrics exposed unauthenticated (/metrics)",
                         "target": url.rstrip("/") + "/metrics",
                         "evidence": f"GET /metrics -> 200, {len(metrics_body)} bytes of internal series",
                         "why": "Internal metrics leak traffic patterns, versions, and infrastructure detail that aid targeted attacks.",
                         "fix": "Require authentication (or network policy) on /metrics and admin telemetry endpoints."})
    return findings

def check_monitoring_signals(url, headers, routes=None):
    base = url.rstrip("/")
    # v11: metrics also hide under discovered sensitive directories
    # (/internal/metrics in the S2 eval).
    candidates = ["/metrics", "/internal/metrics", "/admin/metrics"]
    for r in (routes or []):
        p = r["path"]
        if p.endswith("/") and any(t in p for t in ("internal", "admin", "private")):
            cand = p + "metrics"
            if cand not in candidates:
                candidates.append(cand)
    for cand in candidates[:6]:
        mstatus, _mh, mbody = http_get(base + cand, timeout=5)
        findings = evaluate_monitoring(url, headers, mstatus, mbody)
        metrics = [f for f in findings if "metrics exposed" in f["title"]]
        if metrics:
            metrics[0]["title"] = f"Monitoring metrics exposed unauthenticated ({cand})"
            metrics[0]["target"] = base + cand
            metrics[0]["evidence"] = f"GET {cand} -> 200, {len(mbody)} bytes of internal series"
            return findings
    mstatus, _mh, mbody = http_get(base + "/metrics", timeout=5)
    return evaluate_monitoring(url, headers, mstatus, mbody)

SENSITIVE_ROBOTS_HINTS = ("admin", "backup", "internal", ".env", "config",
                          "private", "secret", "staging", "debug", ".git")

def evaluate_robots(base, status, body):
    """Pure robots.txt evaluator: Disallow entries that advertise secrets."""
    if status != 200 or not body:
        return []
    sensitive = []
    for line in body.splitlines():
        line = line.strip()
        if line.lower().startswith("disallow:"):
            path = line.split(":", 1)[1].strip()
            # Segment-level matching: /admin-login is a public login page,
            # not an advertised admin surface (weak-apps FP).
            segments = [s for s in path.lower().split("/") if s]
            if any(seg == hint or seg.startswith(hint + ".")
                   for seg in segments for hint in SENSITIVE_ROBOTS_HINTS):
                sensitive.append(path)
    if sensitive:
        return [{"check": "robots-disclosure", "severity": "low",
                 "title": "robots.txt advertises sensitive paths",
                 "target": base + "/robots.txt",
                 "evidence": f"sensitive Disallow entries: {', '.join(sensitive[:6])}",
                 "why": "robots.txt is public; listing admin/backup/internal paths hands attackers a map of what you most want hidden.",
                 "fix": "Remove sensitive paths from robots.txt; protect them with authentication, not obscurity."}]
    return []

def check_robots_disclosure(base):
    base = base.rstrip("/")
    status, _, body = http_get(base + "/robots.txt", timeout=5)
    return evaluate_robots(base, status, body)

def extract_script_srcs(html):
    return re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", html or "", re.IGNORECASE)

def check_sourcemaps(base):
    """Source-map exposure: shipped .js.map files disclose original source."""
    base = base.rstrip("/")
    _s, _h, body = http_get(base + "/", timeout=5)
    findings = []
    for src in extract_script_srcs(body)[:6]:
        map_url = src if src.startswith("http") else base + (src if src.startswith("/") else "/" + src)
        map_url = map_url + ".map"
        status, _, mbody = http_get(map_url, timeout=5)
        if status == 200 and ('"sourcesContent"' in mbody or '"mappings"' in mbody):
            findings.append({"check": "sourcemap-exposure", "severity": "medium",
                             "title": "JavaScript source map publicly served (original source disclosed)",
                             "target": map_url,
                             "evidence": f"GET {map_url} -> 200 with sourcesContent ({len(mbody)} bytes)",
                             "why": "Source maps reconstruct unminified source — comments, internal routes, and sometimes secrets — for anyone who asks.",
                             "fix": "Do not deploy .map files to production, or gate them behind authentication; strip sourcesContent if maps must ship."})
            break
    return findings

OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json",
                 "/api/swagger.json", "/v3/api-docs", "/api/spec.json",
                 "/swagger/v1/swagger.json")

def evaluate_openapi(base, path, status, body):
    if status != 200 or not body:
        return []
    try:
        doc = json.loads(body)
    except Exception:
        return []
    if not isinstance(doc, dict) or "paths" not in doc:
        return []
    if not (doc.get("openapi") or doc.get("swagger")):
        return []
    paths = list((doc.get("paths") or {}).keys())
    admin_paths = [p for p in paths if "admin" in p.lower() or "internal" in p.lower()]
    sev = "high" if admin_paths else "medium"
    return [{"check": "openapi-exposure", "severity": sev,
             "title": "OpenAPI schema publicly served (full API map disclosed)",
             "target": base + path,
             "evidence": f"GET {path} -> 200 OpenAPI doc, {len(paths)} paths"
                         + (f" incl. admin surface: {', '.join(admin_paths[:4])}" if admin_paths else ""),
             "why": "A public schema enumerates every endpoint, parameter, and admin route — blind probing becomes targeted exploitation.",
             "fix": "Require authentication for schema/docs endpoints in production, or publish a redacted public subset."}]

def check_openapi_exposure(base):
    base = base.rstrip("/")
    for path in OPENAPI_PATHS:
        status, _, body = http_get(base + path, timeout=5)
        findings = evaluate_openapi(base, path, status, body)
        if findings:
            return findings
    status, _, body = http_get(base + "/api/docs", timeout=5)
    # Structural UI markers: a blog article mentioning "openapi" is not
    # an API docs UI (weak-apps FP).
    low = body.lower()
    ui_markers = ("swagger-ui" in low or 'id="swagger-ui"' in low
                  or "swagger ui" in low or "redoc" in low
                  or "openapi" in low and ("<script" in low or "swagger" in low))
    if status == 200 and ui_markers:
        return [{"check": "openapi-exposure", "severity": "medium",
                 "title": "API documentation UI publicly served (/api/docs)",
                 "target": base + "/api/docs",
                 "evidence": "GET /api/docs -> 200 Swagger/OpenAPI UI",
                 "why": "Interactive API docs disclose the full endpoint map and invite unauthenticated exploration.",
                 "fix": "Gate API docs behind authentication in production."}]
    return []

ERROR_SIGNATURES = ("traceback (most recent call last)", "stack trace",
                    "at java.", "system.exception", "fatal error:",
                    "parse error", "sql syntax", "ora-",
                    "microsoft ole db", "pg_query", "mysql_fetch")

def evaluate_error_body(base, status, body):
    """Pure verbose-error evaluator: stack traces / internals in error pages."""
    text = (body or "").lower()
    hits = [sig for sig in ERROR_SIGNATURES if sig in text]
    # A bare "Warning:" is ordinary copy (maintenance notices); a PHP
    # warning discloses internals only with its file path / line number.
    if "warning: " in text and (" in /" in text or "on line" in text):
        hits.append("warning: <path>")
    if status >= 500 and hits:
        return [{"check": "error-disclosure", "severity": "medium",
                 "title": "Verbose error page discloses stack trace / internals",
                 "target": base,
                 "evidence": f"HTTP {status} body contains: {', '.join(hits[:3])}",
                 "why": "Stack traces leak file paths, framework versions, and query structure that accelerate targeted exploitation.",
                 "fix": "Return generic error pages in production; log details server-side with a correlation id."}]
    return []

def check_error_disclosure(base):
    base = base.rstrip("/")
    for path in ("/boom", "/api/boom", "/error"):
        # http_send reads error bodies (http_get discards them on HTTPError).
        status, _, body = http_send(base + path, method="GET", timeout=5)
        findings = evaluate_error_body(base + path, status, body)
        if findings:
            return findings
    return []

# --- Authenticated probe pack (scope-gated) ---------------------------------
# Runs ONLY when the operator supplies a test-account profile (auth dict).
# Convention endpoints (documented): POST {login_path} {username,password}
# -> session cookie; GET {whoami_path} -> 200 when session valid;
# POST {logout_path}. The demo estate implements this convention; real
# estates adapt paths via the auth profile.

def _cookie_value(headers, name):
    raw = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    for part in raw.split(","):
        part = part.strip()
        if part.startswith(name + "="):
            return part.split("=", 1)[1].split(";")[0]
    return None

def _session_cookie(headers):
    raw = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    m = re.search(r"(session|sid|auth|token)[^=;]*=([^;]+)", raw, re.IGNORECASE)
    return m.group(2) if m else None

def _login(base, auth, username, password):
    return http_send(base + auth.get("login_path", "/login"), method="POST",
                     data=json.dumps({"username": username, "password": password}),
                     headers={"Content-Type": "application/json"}, timeout=6)

def check_auth_session(base, auth):
    """Session lifecycle: fixation, post-auth cookie flags, logout reuse."""
    findings = []
    base = base.rstrip("/")
    _s, pre_headers, _b = http_get(base + "/", timeout=5)
    pre_session = _session_cookie(pre_headers)
    status, headers, _body = _login(base, auth, auth["username"], auth["password"])
    if status not in (200, 201, 302):
        return findings  # login itself failed; other probes report nothing
    post_session = _session_cookie(headers)
    raw_cookie = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    if pre_session and post_session and pre_session == post_session:
        findings.append({"check": "auth-session", "severity": "high",
                         "title": "Session fixation: session id unchanged after login",
                         "target": base + auth.get("login_path", "/login"),
                         "evidence": f"pre-auth session id == post-auth session id ({post_session[:16]}…)",
                         "why": "If the session id survives authentication, an attacker who plants a session id rides the victim's authenticated session.",
                         "fix": "Rotate the session id on every privilege change (login, role elevation)."})
    missing = []
    low = raw_cookie.lower()
    if "httponly" not in low:
        missing.append("HttpOnly")
    if "samesite" not in low:
        missing.append("SameSite")
    if base.startswith("https://") and "secure" not in low:
        missing.append("Secure")
    if missing:
        findings.append({"check": "auth-session", "severity": "medium",
                         "title": f"Authenticated session cookie missing flags: {', '.join(missing)}",
                         "target": base + auth.get("login_path", "/login"),
                         "evidence": f"login Set-Cookie: {raw_cookie[:140]}",
                         "why": "The post-auth session cookie is the crown jewel; missing flags turn XSS/CSRF/transport slips into session theft.",
                         "fix": "Set Secure; HttpOnly; SameSite=Lax (or Strict) on the session cookie at login."})
    cookie_hdr = {"Cookie": raw_cookie.split(";")[0]} if raw_cookie else {}
    whoami = auth.get("whoami_path", "/api/whoami")
    wstatus, _wh, _wb = http_request(base + whoami, headers=cookie_hdr, timeout=5)
    if wstatus == 200:
        http_send(base + auth.get("logout_path", "/logout"), method="POST",
                  data="{}", headers=dict(cookie_hdr, **{"Content-Type": "application/json"}),
                  timeout=5)
        rstatus, _rh, _rb = http_request(base + whoami, headers=cookie_hdr, timeout=5)
        if rstatus == 200:
            findings.append({"check": "auth-session", "severity": "high",
                             "title": "Logout does not invalidate the session (reuse accepted)",
                             "target": base + auth.get("logout_path", "/logout"),
                             "evidence": f"GET {whoami} with pre-logout cookie -> 200 after logout",
                             "why": "Sessions that survive logout stay valid for anyone holding the cookie — shared-device and stolen-cookie risk.",
                             "fix": "Invalidate the session server-side at logout; reject reuse with 401."})
    return findings

def _session_cookie_header(headers):
    raw = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    return {"Cookie": raw.split(";")[0]} if raw else {}


def check_authz_boundary(base, auth):
    """Two-account BAC/IDOR matrix (v10): A vs B cross-account access.

    Cells (all scope-gated, non-destructive):
    - control: A reads A's object, B reads B's object (must succeed)
    - A reads B's object, B reads A's object (must be 403/404)
    - A reversible-writes B's object: PUT with the object's CURRENT
      values (read first) — a no-op write that proves write access
      without changing state (must be 403/404)
    """
    base = base.rstrip("/")
    other = auth.get("other_user") or {}
    if not other.get("username") or not auth.get("username"):
        return []
    users = {
        auth["username"]: {"password": auth["password"],
                           "path": auth.get("victim_object_path", "/api/orders/1001"),
                           "marker": auth.get("victim_marker", "")},
        other["username"]: {"password": other["password"],
                            "path": auth.get("other_object_path", "/api/orders/1002"),
                            "marker": auth.get("other_marker", f"{other['username']}@example.com")},
    }
    sessions = {}
    for name, info in users.items():
        status, headers, _b = _login(base, auth, name, info["password"])
        if status not in (200, 201, 302):
            return []  # cannot establish both sessions; matrix invalid
        sessions[name] = _session_cookie_header(headers)
    names = list(users)
    a_name, b_name = names[0], names[1]
    findings = []
    # Controls: each user reads their OWN object.
    controls = {}
    for name in names:
        st, _h, body = http_request(base + users[name]["path"],
                                    headers=sessions[name], timeout=5)
        controls[name] = (st == 200 and (not users[name]["marker"] or users[name]["marker"] in body))
    if not all(controls.values()):
        return []  # controls failed: probe cannot distinguish authz from breakage
    # Cross-account reads.
    for reader, owner in ((a_name, b_name), (b_name, a_name)):
        st, _h, body = http_request(base + users[owner]["path"],
                                    headers=sessions[reader], timeout=5)
        if st == 200 and users[owner]["marker"] and users[owner]["marker"] in body:
            findings.append({
                "check": "authz-boundary", "severity": "high",
                "title": "Horizontal authorization bypass: authenticated user reads another user's object",
                "target": base + users[owner]["path"],
                "evidence": (f"matrix: {reader} reads own object OK (control); "
                             f"{reader} GET {users[owner]['path']} ({owner}'s object) -> 200 "
                             f"containing {owner} marker {users[owner]['marker']}"),
                "why": "Authentication without per-object ownership checks lets any account read every customer's data (authenticated IDOR).",
                "fix": "Enforce ownership/tenant checks on every object access; return 403/404 for foreign objects."})
    # Reversible cross-account write: PUT the object's current values back.
    st, _h, body = http_request(base + users[b_name]["path"],
                                headers=sessions[b_name], timeout=5)
    noop = {}
    try:
        current = json.loads(body or "{}")
        noop = {k: current[k] for k in ("item", "total") if k in current}
    except Exception:
        noop = {}
    wst, _wh, _wb = http_send(base + users[b_name]["path"], method="PUT",
                              data=json.dumps(noop),
                              headers=dict(sessions[a_name], **{"Content-Type": "application/json"}),
                              timeout=5)
    if wst in (200, 201, 204):
        findings.append({
            "check": "authz-boundary", "severity": "high",
            "title": "Cross-account write accepted: user modifies another user's object (reversible probe)",
            "target": base + users[b_name]["path"],
            "evidence": (f"matrix: {a_name} PUT {users[b_name]['path']} with no-op values {noop} "
                         f"-> {wst} (expected 403/404); probe is reversible: it rewrites "
                         "the object's current values, changing nothing"),
            "why": "Write-side authorization is missing: any authenticated account can modify other customers' objects (authenticated IDOR, write).",
            "fix": "Enforce ownership/tenant checks on writes as well as reads; return 403/404 for foreign objects."})
    return findings

def check_auth_lockout(base, auth):
    """Login rate limiting: repeated failures must trigger throttling."""
    base = base.rstrip("/")
    probe_user = auth.get("lockout_probe_user", "aegisops-lockout-probe")
    statuses = []
    for _ in range(6):
        status, _h, _b = _login(base, auth, probe_user, "wrong-password-probe")
        statuses.append(status)
    if not any(s != 0 for s in statuses):
        return []  # login endpoint unreachable: inconclusive, never claimed
    if 429 not in statuses and statuses[-1] != 423:
        return [{"check": "auth-lockout", "severity": "medium",
                 "title": "No login rate limiting (6 failed attempts unthrottled)",
                 "target": base + auth.get("login_path", "/login"),
                 "evidence": f"6 failed logins -> statuses {statuses} (no 429/423)",
                 "why": "Unthrottled login endpoints allow credential stuffing and password spraying at line rate.",
                 "fix": "Rate-limit per account + IP with progressive delays/lockout and alerting; add MFA for sensitive accounts."}]
    return []

# ---------------------------------------------------------------------------
# AI-generated-apps ("vibe-coding") pack (v10): the mistakes AI code
# generators ship most — secrets in JS bundles, open Supabase RLS,
# open Firebase rules. Evidence is always redacted.
# ---------------------------------------------------------------------------
SECRET_PATTERNS = [
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"), "critical"),
    ("Stripe live secret key", re.compile(r"sk_live_[A-Za-z0-9]{16,}"), "critical"),
    ("AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}"), "critical"),
    ("GitHub token", re.compile(r"ghp_[A-Za-z0-9]{20,}"), "high"),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"), "high"),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "critical"),
]


def _redact(secret):
    s = secret or ""
    digest = _hashlib.sha256(s.encode()).hexdigest()[:12]
    return f"{s[:4]}…{s[-2:]} (sha256:{digest}, {len(s)} chars, redacted)"


def _jwt_role(token):
    try:
        import base64 as _b64
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(_b64.urlsafe_b64decode(payload).decode())
        return data.get("role", "")
    except Exception:
        return ""


def evaluate_js_bundle(url, body):
    """Pure evaluator: secret patterns in a JS bundle (redacted evidence)."""
    findings = []
    body = body or ""
    for name, pattern, sev in SECRET_PATTERNS:
        m = pattern.search(body)
        if m:
            findings.append({
                "check": "vibe-keys", "severity": sev,
                "title": f"{name} exposed in client JS bundle",
                "target": url,
                "evidence": f"{name} matched in {url}: {_redact(m.group(0))}",
                "why": "Anything shipped to the browser is public. A live provider key in a JS bundle lets anyone spend/abuse the account it belongs to.",
                "fix": "Revoke/rotate the key now, move provider calls behind your server, and keep secrets in server-side env/secret stores only."})
    for m in re.finditer(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", body):
        if _jwt_role(m.group(0)) == "service_role":
            findings.append({
                "check": "vibe-keys", "severity": "critical",
                "title": "Supabase service_role key exposed in client JS bundle",
                "target": url,
                "evidence": f"JWT with role=service_role in {url}: {_redact(m.group(0))}",
                "why": "The service_role key bypasses Row Level Security entirely — full database read/write for anyone who views page source.",
                "fix": "Rotate the service_role key, ship only the anon key to clients, and enforce RLS policies server-side."})
            break
    return findings


def check_js_secrets(base):
    """Fetch the homepage's JS bundles and scan for exposed secrets."""
    base = base.rstrip("/")
    _st, _h, body = http_get(base + "/", timeout=5)
    srcs = re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", body or "")
    urls = []
    for src in srcs[:6]:
        urls.append(src if src.startswith("http") else base + "/" + src.lstrip("/"))
    if not urls:
        urls = [base + "/static/app.js"]
    findings = []
    for url in urls:
        st, _h2, js = http_get(url, timeout=5)
        if st == 200 and js:
            findings += evaluate_js_bundle(url, js)
    return findings


def evaluate_supabase_response(table, status, body):
    """Pure evaluator: anon-readable rows = open RLS."""
    if status == 200:
        try:
            rows = json.loads(body or "[]")
        except Exception:
            rows = None
        if isinstance(rows, list) and rows:
            return [{"check": "supabase-rls", "severity": "critical",
                     "title": f"Supabase table '{table}' readable with anon key (RLS open)",
                     "target": table,
                     "evidence": f"GET /rest/v1/{table} with anon key -> 200 with {len(rows)} row(s)",
                     "why": "Row Level Security is disabled or permissive: anyone with the public anon key reads the table.",
                     "fix": "Enable RLS and add least-privilege policies; verify anon reads return no rows."}]
    return []


def check_supabase_rls(supabase_url, anon_key, tables=("users", "profiles", "orders")):
    findings = []
    base = (supabase_url or "").rstrip("/")
    if not base or not anon_key:
        return findings
    for table in tables:
        st, _h, body = http_request(f"{base}/rest/v1/{table}",
                                    headers={"apikey": anon_key,
                                             "Authorization": f"Bearer {anon_key}"},
                                    timeout=5)
        for f in evaluate_supabase_response(table, st, body):
            f["target"] = f"{base}/rest/v1/{table}"
            findings.append(f)
    return findings


def evaluate_firebase_response(path, status, body):
    if status == 200 and body and body.strip() not in ("null", "{}"):
        return [{"check": "firebase-rules", "severity": "critical",
                 "title": "Firebase database readable without authentication (open rules)",
                 "target": path,
                 "evidence": f"GET {path} unauthenticated -> 200 with data ({len(body)} bytes)",
                 "why": "Open Firebase rules (read: true) expose the whole database to the internet.",
                 "fix": "Set rules to authenticated, per-user access (auth.uid checks); verify unauthenticated reads return 401."}]
    return []


def check_firebase_rules(firebase_url, paths=("/users.json", "/.json")):
    findings = []
    base = (firebase_url or "").rstrip("/")
    if not base:
        return findings
    for path in paths:
        st, _h, body = http_get(base + path, timeout=5)
        findings += evaluate_firebase_response(base + path, st, body)
        if findings:
            break
    return findings


def check_honeytoken(canary_log_url):
    """Honeytoken canary: alert when a planted canary credential is used.

    The demo estate plants a canary key in the weak target's exposed .env
    and a canary listener logs any use of it. This probe reads the
    listener log: a hit means something harvested and used the canary —
    detection proof, not just prevention.
    """
    # v14: the canary listener is operator infrastructure, not a scan
    # target, so the target-scoped run policy (authorized domains /
    # ports) must not block it. Destination-class policy still
    # applies: metadata/private blocked; loopback only for an
    # explicit loopback canary or the operator lab env flag.
    host = (urllib.request.urlparse(canary_log_url).hostname or "").lower()
    policy = _netpolicy.NetPolicy(
        allow_loopback_lab=host in ("127.0.0.1", "localhost", "::1")
        or _env_flag("AEGISOPS_ALLOW_LOOPBACK_LAB"),
        allow_private_lab=_env_flag("AEGISOPS_ALLOW_PRIVATE_LAB"))
    with netpolicy_context(policy):
        status, _h, body = http_get(canary_log_url, timeout=5)
    if status != 200:
        return []
    try:
        log = json.loads(body)
    except Exception:
        return []
    hits = log.get("hits") or []
    if hits:
        first = hits[0]
        return [{"check": "honeytoken", "severity": "critical",
                 "title": "Honeytoken canary TRIGGERED (planted credential was used)",
                 "target": canary_log_url,
                 "evidence": f"{len(hits)} canary hit(s); first from {first.get('source','?')} "
                             f"at {first.get('time','?')} presenting key {first.get('key','?')[:24]}…",
                 "why": "A planted canary credential has no legitimate use; any use proves the exposed file was harvested and acted on — active exploitation, detected.",
                 "fix": "Treat as an incident: rotate the real credentials the canary mimicked, hunt for the harvester, and close the exposure that leaked it."}]
    return []


# ---------------------------------------------------------------------------
# v11 detectors — built against the weakest v10 eval areas (EVAL-V10.md):
# route discovery (S2 47.9%), missing probe classes (Juice Shop 27.8%:
# SQLi, XXE, DOM XSS), and composition classes the corpus drills demand
# (prototype pollution, subdomain takeover). Every claim needs a control
# differential or a canary read-back; candidates are labeled candidates.
# ---------------------------------------------------------------------------

SQL_ERROR_SIGNATURES = (
    ("sqlite", ("sqlite3.operationalerror", "sqlite_error", "near \"",
                "unrecognized token", "incomplete input")),
    ("mysql", ("you have an error in your sql syntax", "mysql_fetch",
               "warning: mysql", "mysqli_sql_exception")),
    ("postgres", ("pg_query", "psql:", "postgresql query failed",
                  "unterminated quoted string", "syntax error at or near")),
    ("mssql", ("microsoft ole db", "unclosed quotation mark",
               "incorrect syntax near", "sqlserver")),
    ("oracle", ("ora-00933", "ora-01756", "ora-00936", "ora-00942")),
    ("generic", ("sql syntax", "syntax error", "database error",
                 "query failed", "sqlstate")),
)


def _sql_error_signature(body):
    low = (body or "").lower()
    for engine, sigs in SQL_ERROR_SIGNATURES:
        for sig in sigs:
            if sig in low:
                return engine, sig
    return None


def _body_similarity(a, b):
    """Cheap token-set Jaccard for boolean-differential comparison."""
    ta = set(re.findall(r"[A-Za-z0-9_]{3,}", (a or "").lower()))
    tb = set(re.findall(r"[A-Za-z0-9_]{3,}", (b or "").lower()))
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def evaluate_sqli_differential(baseline, quote_body, true_body, false_body):
    """Pure verdict for one parameter. Returns dict with error_engine,
    boolean_differential, verdict ('confirmed'|'candidate'|None)."""
    base_sig = _sql_error_signature(baseline)
    quote_sig = _sql_error_signature(quote_body)
    error_diff = bool(quote_sig) and quote_sig != base_sig
    sim_true = _body_similarity(baseline, true_body)
    sim_false = _body_similarity(baseline, false_body)
    boolean_diff = sim_true >= 0.85 and sim_false <= sim_true - 0.25
    verdict = None
    if error_diff and boolean_diff:
        verdict = "confirmed"
    elif error_diff or boolean_diff:
        verdict = "candidate"
    return {"error_engine": quote_sig[0] if error_diff else None,
            "error_signature": quote_sig[1] if error_diff else None,
            "boolean_differential": boolean_diff,
            "sim_true": round(sim_true, 3), "sim_false": round(sim_false, 3),
            "verdict": verdict}


SQLI_CONVENTIONAL = (("/search", "q"), ("/product", "id"), ("/item", "id"),
                     ("/api/search", "q"), ("/api/products", "id"),
                     ("/user", "id"), ("/page", "id"))


def _param_url(base, path, param, value):
    from urllib.parse import quote
    return f"{base}{path}?{param}={quote(value, safe='')}"


def check_sqli(base, routes=None):
    """SQL injection: DB error-signature differential + boolean
    differential on discovered and conventional parameters. 'Confirmed'
    requires both differentials; a single differential is reported as a
    labeled candidate, never as proven injection."""
    findings = []
    base = base.rstrip("/")
    candidates = list(SQLI_CONVENTIONAL)
    seen = set(candidates)
    for r in (routes or []):
        if r["method"] == "GET":
            for p in r["params"]:
                key = (r["path"], p)
                if key not in seen:
                    seen.add(key)
                    candidates.append(key)
    for path, param in candidates[:24]:
        s0, _h0, baseline = http_get(_param_url(base, path, param, "aegisops1"), timeout=5)
        if s0 == 0:
            continue
        _s1, _h1, quote_body = http_get(_param_url(base, path, param, "aegisops1'"), timeout=5)
        # Error leg: quote payload vs plain baseline. Numeric contexts
        # need a numeric quote ("1'") to break syntax.
        v_err = evaluate_sqli_differential(baseline, quote_body, baseline, baseline)
        if v_err["error_engine"] is None:
            _sq, _hq, num_quote = http_get(_param_url(base, path, param, "1'"), timeout=5)
            _sb, _hb, num_base = http_get(_param_url(base, path, param, "1"), timeout=5)
            v_num = evaluate_sqli_differential(num_base, num_quote, num_base, num_base)
            if v_num["error_engine"] is not None:
                v_err = v_num
        # Boolean leg needs a baseline that RETURNS rows: an unmatched
        # search term makes true/false bodies identical (both empty).
        # Empty value matches LIKE '%%' and most search defaults.
        _se, _he, baseline_empty = http_get(_param_url(base, path, param, ""), timeout=5)
        # Boolean pairs (string-closing, no comment: comment
        # termination unbalances parenthesized queries — Juice Shop
        # eval). AND (string context), OR (equality context), LIKE
        # '%...%' context (pattern must end '%'=' so the template's
        # trailing %' completes an equality, not a bare string), and
        # a comment-terminated fallback. Take the pair that separates.
        _s1n, _h1n, baseline_one = http_get(_param_url(base, path, param, "1"), timeout=5)
        verdict = None
        for true_val, false_val, pair_baseline in (
                ("' AND '1'='1", "' AND '1'='2", baseline_empty),
                ("' OR '1'='1", "' OR '1'='2", baseline_empty),
                ("%' AND '1'='1' AND '%'='", "%' AND '1'='2' AND '%'='", baseline_empty),
                ("' AND '1'='1'-- ", "' AND '1'='2'-- ", baseline_empty),
                # Numeric context (id = {input}): baseline "1" returns
                # the row; AND 1=2 empties it.
                ("1 AND 1=1", "1 AND 1=2", baseline_one),
                ("1 OR 1=1", "1 OR 1=2", baseline_one)):
            _s2, _h2, true_body = http_get(_param_url(base, path, param, true_val), timeout=5)
            _s3, _h3, false_body = http_get(_param_url(base, path, param, false_val), timeout=5)
            v = evaluate_sqli_differential(pair_baseline, pair_baseline, true_body, false_body)
            if v["boolean_differential"]:
                verdict = v
                break
            if verdict is None:
                verdict = v
        # Merge legs: confirmed needs error + boolean; either alone is
        # a labeled candidate.
        error_diff = v_err["error_engine"] is not None
        boolean_diff = bool(verdict and verdict["boolean_differential"])
        verdict = {
            "error_engine": v_err["error_engine"],
            "error_signature": v_err["error_signature"],
            "boolean_differential": boolean_diff,
            "sim_true": verdict["sim_true"] if verdict else 0.0,
            "sim_false": verdict["sim_false"] if verdict else 0.0,
            "verdict": ("confirmed" if error_diff and boolean_diff
                        else "candidate" if error_diff or boolean_diff else None),
        }
        if verdict["verdict"] == "confirmed":
            findings.append({
                "check": "sqli", "severity": "critical",
                "title": f"SQL injection confirmed by error + boolean differential ({path}?{param}=)",
                "target": base + path,
                "evidence": (f"{verdict['error_engine']} error signature "
                             f"'{verdict['error_signature']}' on quote payload (absent in baseline); "
                             f"boolean pair: true-similarity {verdict['sim_true']}, "
                             f"false-similarity {verdict['sim_false']}"),
                "why": "Attacker-controlled SQL reaches the database: data theft, auth bypass, and (engine-dependent) file write / command execution.",
                "fix": "Parameterized queries / prepared statements everywhere; least-privilege DB user; never concatenate input into SQL."})
        elif verdict["verdict"] == "candidate":
            leg = ("DB error signature differential" if verdict["error_engine"]
                   else "boolean differential")
            findings.append({
                "check": "sqli", "severity": "medium",
                "title": f"SQL injection candidate — {leg} only ({path}?{param}=)",
                "target": base + path,
                "evidence": (f"single differential fired ({leg}); error_engine="
                             f"{verdict['error_engine']}, sim_true={verdict['sim_true']}, "
                             f"sim_false={verdict['sim_false']} — needs manual confirmation"),
                "why": "One injection differential fired but the second did not; treated as a candidate, not proof.",
                "fix": "Confirm manually, then parameterize the query."})
    return findings


# ---------------------------------------------------------------------------
# v12: POST/JSON injection suite. v11's SQLi probe was GET-only — the
# dominant real-world injection surface (login/search forms, JSON APIs)
# went unprobed. Same evidence bar as v11: 'confirmed' needs the error
# differential AND the boolean differential; a single leg is a labeled
# candidate. NoSQL operator injection gets an auth-bypass differential
# with an $eq control so a permissive-but-honest endpoint cannot fire it.
# ---------------------------------------------------------------------------

SQLI_POST_CONVENTIONAL = (
    ("/search", ("q",)), ("/api/search", ("q",)),
    ("/login", ("username",)), ("/api/login", ("username",)),
    ("/api/products/search", ("q",)), ("/products/search", ("q",)),
    ("/api/items", ("id",)), ("/item", ("id",)),
)

NOSQL_LOGIN_PATHS = ("/api/login", "/login", "/api/auth/login",
                     "/auth/login", "/api/users/login")


def _post_candidates(routes):
    """(path, fields) POST candidates: discovered POST routes first
    (form fields + params), then conventional POST endpoints."""
    out, seen = [], set()
    for r in (routes or []):
        if r.get("method") in ("POST", "PUT", "PATCH") and "{" not in r.get("path", ""):
            fields = tuple(r.get("form_fields") or ()) + tuple(r.get("params") or ())
            fields = tuple(dict.fromkeys(fields)) or ("q",)
            if r["path"] not in seen:
                seen.add(r["path"])
                out.append((r["path"], fields[:3]))
    for path, fields in SQLI_POST_CONVENTIONAL:
        if path not in seen:
            seen.add(path)
            out.append((path, fields))
    return out[:16]


def _post_form(base, path, fields, field, value):
    from urllib.parse import urlencode
    data = {f: ("aegisops1" if f != field else value) for f in fields}
    if field not in data:
        data[field] = value
    return http_send(base + path, method="POST", data=urlencode(data),
                     headers={"Content-Type": "application/x-www-form-urlencoded"},
                     timeout=5)


def _post_json(base, path, fields, field, value):
    data = {f: ("aegisops1" if f != field else value) for f in fields}
    if field not in data:
        data[field] = value
    return http_send(base + path, method="POST", data=json.dumps(data),
                     headers={"Content-Type": "application/json"}, timeout=5)


def _sqli_post_leg(post_fn, base, path, fields, field):
    """One encoding leg (form or JSON) of the POST SQLi differential.
    Returns the merged verdict dict (same shape as the GET probe)."""
    s0, _h, baseline = post_fn(base, path, fields, field, "aegisops1")
    if s0 == 0:
        return None
    _s, _h, quote_body = post_fn(base, path, fields, field, "aegisops1'")
    v_err = evaluate_sqli_differential(baseline, quote_body, baseline, baseline)
    if v_err["error_engine"] is None:
        _s, _h, num_quote = post_fn(base, path, fields, field, "1'")
        _s, _h, num_base = post_fn(base, path, fields, field, "1")
        v_num = evaluate_sqli_differential(num_base, num_quote, num_base, num_base)
        if v_num["error_engine"] is not None:
            v_err = v_num
    _s, _h, baseline_empty = post_fn(base, path, fields, field, "")
    _s, _h, baseline_one = post_fn(base, path, fields, field, "1")
    verdict = None
    for true_val, false_val, pair_baseline in (
            ("' AND '1'='1", "' AND '1'='2", baseline_empty),
            ("' OR '1'='1", "' OR '1'='2", baseline_empty),
            ("%' AND '1'='1' AND '%'='", "%' AND '1'='2' AND '%'='", baseline_empty),
            ("1 AND 1=1", "1 AND 1=2", baseline_one),
            ("1 OR 1=1", "1 OR 1=2", baseline_one)):
        _s, _h, true_body = post_fn(base, path, fields, field, true_val)
        _s, _h, false_body = post_fn(base, path, fields, field, false_val)
        v = evaluate_sqli_differential(pair_baseline, pair_baseline, true_body, false_body)
        if v["boolean_differential"]:
            verdict = v
            break
        if verdict is None:
            verdict = v
    error_diff = v_err["error_engine"] is not None
    boolean_diff = bool(verdict and verdict["boolean_differential"])
    return {"error_engine": v_err["error_engine"],
            "error_signature": v_err["error_signature"],
            "boolean_differential": boolean_diff,
            "sim_true": verdict["sim_true"] if verdict else 0.0,
            "sim_false": verdict["sim_false"] if verdict else 0.0,
            "verdict": ("confirmed" if error_diff and boolean_diff
                        else "candidate" if error_diff or boolean_diff else None)}


def check_sqli_post(base, routes=None):
    """SQL injection in POST bodies (form-encoded and JSON). Mirrors
    the GET probe's two-differential bar on the surface v11 could not
    see: login/search forms and JSON API parameters."""
    findings = []
    base = base.rstrip("/")
    for path, fields in _post_candidates(routes):
        for field in fields:
            best = None
            for encoding, post_fn in (("form", _post_form), ("JSON", _post_json)):
                try:
                    v = _sqli_post_leg(post_fn, base, path, fields, field)
                except Exception:
                    # One candidate's transport/parse failure makes that
                    # leg inconclusive; it must not error the whole probe.
                    continue
                if v is None:
                    continue
                if v["verdict"] == "confirmed":
                    best = (encoding, v)
                    break
                if v["verdict"] == "candidate" and best is None:
                    best = (encoding, v)
            if not best:
                continue
            encoding, verdict = best
            if verdict["verdict"] == "confirmed":
                findings.append({
                    "check": "sqli-post", "severity": "critical",
                    "title": f"SQL injection in POST body confirmed by error + boolean differential ({path} field '{field}', {encoding})",
                    "target": base + path,
                    "evidence": (f"{verdict['error_engine']} error signature "
                                 f"'{verdict['error_signature']}' on quote payload (absent in baseline); "
                                 f"boolean pair: true-similarity {verdict['sim_true']}, "
                                 f"false-similarity {verdict['sim_false']} ({encoding} body)"),
                    "why": "Attacker-controlled SQL in a POST body reaches the database: data theft, auth bypass, and (engine-dependent) file write / command execution.",
                    "fix": "Parameterized queries / prepared statements everywhere; least-privilege DB user; never concatenate input into SQL."})
            else:
                leg = ("DB error signature differential" if verdict["error_engine"]
                       else "boolean differential")
                findings.append({
                    "check": "sqli-post", "severity": "medium",
                    "title": f"SQL injection candidate in POST body — {leg} only ({path} field '{field}', {encoding})",
                    "target": base + path,
                    "evidence": (f"single differential fired ({leg}); error_engine="
                                 f"{verdict['error_engine']}, sim_true={verdict['sim_true']}, "
                                 f"sim_false={verdict['sim_false']} — needs manual confirmation"),
                    "why": "One injection differential fired but the second did not; treated as a candidate, not proof.",
                    "fix": "Confirm manually, then parameterize the query."})
    return findings


def evaluate_nosqli_differential(wrong_status, wrong_body, op_status, op_body,
                                 eq_status, eq_body):
    """Pure verdict for JSON operator injection. Confirmed requires:
    plain wrong credentials rejected, operator payload accepted, and
    the $eq control (operator syntax, non-matching value) rejected —
    so an endpoint that accepts everything cannot fire this."""
    def accepted(status, body):
        if status in (200, 201) and body:
            low = body.lower()
            if any(m in low for m in ('"token"', '"session"', "welcome",
                                      '"success": true', '"success":true',
                                      '"authenticated": true', '"authenticated":true')):
                return True
            if any(m in low for m in ("invalid", "incorrect", "denied",
                                      "unauthorized", "failed")):
                return False
            return status == 200
        return False
    wrong_ok = accepted(wrong_status, wrong_body)
    op_ok = accepted(op_status, op_body)
    eq_ok = accepted(eq_status, eq_body)
    verdict = None
    if op_ok and not wrong_ok and not eq_ok:
        verdict = "confirmed"
    elif op_ok and not wrong_ok:
        verdict = "candidate"
    return {"wrong_accepted": wrong_ok, "operator_accepted": op_ok,
            "eq_control_accepted": eq_ok, "verdict": verdict}


def check_nosqli(base, routes=None):
    """NoSQL (Mongo-style) operator injection in JSON login bodies:
    {"$ne": null} / {"$gt": ""} credentials must authenticate while
    plain wrong credentials and an $eq control are rejected."""
    findings = []
    base = base.rstrip("/")
    paths = list(NOSQL_LOGIN_PATHS)
    for r in (routes or []):
        if r.get("method") in ("POST", "PUT") and "login" in r.get("path", "") and r["path"] not in paths:
            paths.insert(0, r["path"])
    user_fields = ("username", "email", "user")
    for path in paths[:8]:
        for uf in user_fields:
            wrong = {uf: "aegisops-nope", "password": "aegisops-nope"}
            ws, _h, wb = http_send(base + path, method="POST", data=json.dumps(wrong),
                                   headers={"Content-Type": "application/json"}, timeout=5)
            if ws == 0 or ws == 404:
                break  # endpoint absent; other user fields won't help
            verdict = None
            op_used = None
            for op in ({"$ne": None}, {"$gt": ""}, {"$regex": "^a"}):
                payload = {uf: op, "password": op}
                os_, _h, ob = http_send(base + path, method="POST", data=json.dumps(payload),
                                        headers={"Content-Type": "application/json"}, timeout=5)
                eq_payload = {uf: {"$eq": "aegisops-nope"}, "password": {"$eq": "aegisops-nope"}}
                es, _h, eb = http_send(base + path, method="POST", data=json.dumps(eq_payload),
                                       headers={"Content-Type": "application/json"}, timeout=5)
                v = evaluate_nosqli_differential(ws, wb, os_, ob, es, eb)
                if v["verdict"] == "confirmed":
                    verdict, op_used = v, op
                    break
                if v["verdict"] == "candidate" and verdict is None:
                    verdict, op_used = v, op
            if not verdict:
                continue
            if verdict["verdict"] == "confirmed":
                findings.append({
                    "check": "nosqli", "severity": "critical",
                    "title": f"NoSQL operator injection — authentication bypass ({path})",
                    "target": base + path,
                    "evidence": (f"plain wrong credentials rejected (HTTP {ws}); operator payload "
                                 f"{json.dumps({uf: op_used, 'password': op_used})} accepted (HTTP {os_}); "
                                 f"$eq control rejected — operator semantics reach the query"),
                    "why": "JSON operator objects are passed into the database query unsanitized: anyone can authenticate as the first matching user without credentials.",
                    "fix": "Reject non-string credential fields; cast/validate types before querying; use parameterized query builders that never interpret user objects as operators."})
                break
            findings.append({
                "check": "nosqli", "severity": "medium",
                "title": f"NoSQL operator injection candidate ({path})",
                "target": base + path,
                "evidence": ("operator payload accepted while plain wrong credentials were rejected, "
                             "but the $eq control was also accepted — endpoint may accept broadly; "
                             "needs manual confirmation"),
                "why": "Operator-shaped input changed the auth outcome, but the control leg did not separate; treated as a candidate, not proof.",
                "fix": "Confirm manually, then reject non-string credential fields."})
            break
    return findings


REDIRECT_PARAMS = ("next", "url", "redirect", "return", "returnurl",
                   "callback", "continue", "dest", "destination", "target")


def check_discovered_routes(base, routes):
    """Run the v10 differentials against DISCOVERED parameterized routes
    (the S2 lesson: shifted routes defeat hard-coded paths). Reflection,
    SSTI arithmetic, and open-redirect legs, each with its control."""
    findings = []
    base = base.rstrip("/")
    for r in (routes or [])[:40]:
        if r["method"] != "GET" or not r["params"]:
            continue
        path = r["path"]
        if "{" in path:
            continue  # path-template routes handled by idor/traversal legs
        for param in r["params"][:3]:
            target = base + path
            # Reflection leg
            s, _h, body = http_get(_param_url(base, path, param, REFLECTION_CANARY), timeout=5)
            if s == 200 and REFLECTION_CANARY in body:
                findings.append({
                    "check": "discovered-reflection", "severity": "medium",
                    "title": f"User input reflected unescaped on discovered route ({path}?{param}=)",
                    "target": target,
                    "evidence": f"Canary {REFLECTION_CANARY} reflected verbatim (route source: {r['source']})",
                    "why": "Unescaped reflection on a real application route is the classic reflected-XSS sink.",
                    "fix": "Context-encode all reflected input; add CSP as defense-in-depth."})
            # SSTI leg (differential arithmetic, same bar as v10) — runs
            # even when reflection fired: one param can carry both sinks.
            _bs, _bh, baseline = http_get(_param_url(base, path, param, "aegisops-baseline"), timeout=5)
            for open_tok, close_tok in (("{{", "}}"), ("${", "}")):
                p49, p64 = f"{open_tok}7*7{close_tok}", f"{open_tok}8*8{close_tok}"
                s1, _h1, b1 = http_get(_param_url(base, path, param, p49), timeout=5)
                if not (s1 == 200 and "49" in b1 and p49 not in b1 and "49" not in baseline):
                    continue
                s2, _h2, b2 = http_get(_param_url(base, path, param, p64), timeout=5)
                if s2 == 200 and "64" in b2 and p64 not in b2 and "64" not in baseline:
                    findings.append({
                        "check": "discovered-ssti", "severity": "high",
                        "title": f"Server-side template injection on discovered route ({path}?{param}=)",
                        "target": target,
                        "evidence": f"{p49} rendered as 49 and {p64} rendered as 64 (benign baseline has neither; route source: {r['source']})",
                        "why": "Template evaluation of user input escalates to sandbox escape and remote code execution in most engines.",
                        "fix": "Never render user input as a template; pass it as data with autoescaping on."})
                    break
            # Open-redirect leg
            if param.lower() in REDIRECT_PARAMS:
                s, headers, _b = http_request(
                    _param_url(base, path, param, "https://example.com/aegisops-probe"),
                    timeout=5, follow_redirects=False)
                loc = headers.get("Location", "") or headers.get("location", "")
                from urllib.parse import urlparse as _up
                if s in (301, 302, 303, 307, 308) and (_up(loc).hostname or "") == "example.com":
                    findings.append({
                        "check": "discovered-open-redirect", "severity": "medium",
                        "title": f"Open redirect on discovered route ({path}?{param}=)",
                        "target": target,
                        "evidence": f"HTTP {s} Location: {loc} (route source: {r['source']})",
                        "why": "Open redirects power phishing and OAuth token theft chains.",
                        "fix": "Allow-list redirect destinations (relative paths only)."})
    return findings


class _XXECanary:
    """Ephemeral loopback listener: an XXE claim needs the target's
    parser to actually fetch our URL."""

    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.hits = []
        hits = self.hits

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                body = b"AEGISOPS-XXE-CANARY"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


XXE_CONVENTIONAL = ("/xml", "/api/xml", "/import", "/api/import",
                    "/upload", "/soap", "/api/soap", "/parse")


def _file_content_reflected(body, control_body):
    """True when body carries file-content-shaped tokens absent from
    the control response (XXE file-read proof without echoing content
    into evidence): a KEY=value line (os-release shape) or at least
    two fresh word tokens (hostname/content shape)."""
    body = body or ""
    control_tokens = set(re.findall(r"[A-Za-z0-9][A-Za-z0-9\-]{1,62}", control_body or ""))
    if re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", body) and "=" not in (control_body or ""):
        return True
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9\-]{1,62}", body)
    fresh = [t for t in tokens if t not in control_tokens
             and t.lower() not in ("aegisops", "parsed", "v", "xml", "error",
                                   "control", "true", "false", "ok")]
    return len(fresh) >= 2


def check_xxe(base, routes=None):
    """XML external entity: external-entity fetch to a loopback canary
    (critical, canary-proven) or internal-entity expansion of a unique
    marker (medium, DTD-processing proof). Control XML without entities
    must stay silent on both legs."""
    findings = []
    base = base.rstrip("/")
    candidates = list(XXE_CONVENTIONAL)
    for r in (routes or []):
        if r["method"] in ("POST", "PUT") and r["path"] not in candidates:
            candidates.append(r["path"])
    token = "aegisops-xxe-7f3a"
    with _XXECanary() as canary:
        canary_url = f"http://127.0.0.1:{canary.port}/{token}"
        control = '<?xml version="1.0"?><aegisops><v>control</v></aegisops>'
        external = ('<?xml version="1.0"?><!DOCTYPE aegisops '
                    f'[<!ENTITY xxe SYSTEM "{canary_url}">]>'
                    '<aegisops><v>&xxe;</v></aegisops>')
        internal = ('<?xml version="1.0"?><!DOCTYPE aegisops '
                    f'[<!ENTITY m "{token}-expanded">]>'
                    '<aegisops><v>&m;</v></aegisops>')
        for path in candidates[:16]:
            url = base + path
            s0, _h0, b0 = http_send(url, "POST", control,
                                    {"Content-Type": "application/xml"}, timeout=5)
            if s0 == 0 or s0 == 404:
                continue
            hits_before = len(canary.hits)
            s1, _h1, b1 = http_send(url, "POST", external,
                                    {"Content-Type": "application/xml"}, timeout=5)
            time.sleep(0.3)
            if len(canary.hits) > hits_before or "AEGISOPS-XXE-CANARY" in (b1 or ""):
                findings.append({
                    "check": "xxe", "severity": "critical",
                    "title": f"XXE: XML parser fetched external entity ({path})",
                    "target": url,
                    "evidence": f"parser requested loopback canary {canary_url} (control XML produced no fetch); canary hits={len(canary.hits)}",
                    "why": "External entities turn XML parsing into SSRF and local-file disclosure (file:// entities read server files).",
                    "fix": "Disable DTDs/external entities in the parser (disallow-doctype-decl or equivalent); use a hardened parser configuration."})
                continue
            # File-read leg: some parsers resolve file:// entities but
            # never fetch http (or egress is blocked). /etc/hostname and
            # /etc/os-release are benign proof files — content reflected
            # back proves the read without touching sensitive data, and
            # the content itself is never echoed into evidence.
            file_proven = None
            for proof_file in ("/etc/hostname", "/etc/os-release"):
                file_read = ('<?xml version="1.0"?><!DOCTYPE aegisops '
                             f'[<!ENTITY xxe SYSTEM "file://{proof_file}">]>'
                             '<aegisops><v>&xxe;</v></aegisops>')
                s3, _h3, b3 = http_send(url, "POST", file_read,
                                        {"Content-Type": "application/xml"}, timeout=5)
                if (s3 == 200 and b3 and b3 != b0 and "error" not in b3.lower()
                        and _file_content_reflected(b3, b0)):
                    file_proven = proof_file
                    break
            if file_proven:
                findings.append({
                    "check": "xxe", "severity": "critical",
                    "title": f"XXE: XML parser read local file via external entity ({path})",
                    "target": url,
                    "evidence": f"file://{file_proven} entity content reflected in response (absent from control XML response; content not reproduced here)",
                    "why": "External entities read server files: credentials, configs, and source code are reachable through the XML parser.",
                    "fix": "Disable DTDs/external entities in the parser (disallow-doctype-decl or equivalent); use a hardened parser configuration."})
                continue
            s2, _h2, b2 = http_send(url, "POST", internal,
                                    {"Content-Type": "application/xml"}, timeout=5)
            if s2 == 200 and f"{token}-expanded" in (b2 or "") and f"{token}-expanded" not in (b0 or ""):
                findings.append({
                    "check": "xxe", "severity": "medium",
                    "title": f"XML parser processes DTD entities ({path}) — XXE surface",
                    "target": url,
                    "evidence": f"internal entity expanded to '{token}-expanded' in response (absent from control); external fetch not observed",
                    "why": "DTD processing is enabled; external-entity and entity-expansion (billion-laughs) attacks depend on parser settings that must be verified.",
                    "fix": "Disable DTDs entirely; if DTDs are required, disable external entities and cap entity expansions."})
    return findings


DOM_SOURCES = ("location.hash", "location.search", "location.href",
               "document.referrer", "document.URL", "document.documentURI",
               "URLSearchParams", "event.data", "window.name")
DOM_SINKS = ("innerHTML", "outerHTML", "document.write", "insertAdjacentHTML",
             "eval(", ".html(", "dangerouslySetInnerHTML")
DOM_SANITIZERS = ("DOMPurify.sanitize", "sanitizeHtml", "escapeHtml",
                  "textContent", "encodeURIComponent", "createTextNode")

# --- v15: framework-aware DOM-XSS dataflow engine ---------------------------
# Replaces the v11 line scan with flow-sensitive taint tracking:
# multi-hop assignments (reassignment to a clean value kills taint),
# destructuring, template literals, one-level interprocedural summaries
# (helper functions that return tainted data or sink a parameter),
# sanitizer modeling beyond name matching (aliases, numeric coercion,
# sanitizer-call span removal), framework sources/sinks (React
# dangerouslySetInnerHTML, Vue v-html, Angular trust bypass + [innerHTML],
# Svelte {@html}, jQuery HTML insertion, router params), and postMessage
# handlers (event.data is a source only when the handler performs no
# origin validation). Every finding carries its full taint path.
# Framework text interpolation (React {x}, Vue {{ x }}, Angular {{ x }})
# is escaped by the framework and is deliberately NOT a sink.

_DOM_SOURCE_RES = (
    (re.compile(r"\blocation\.(hash|search|href)\b"), "location"),
    (re.compile(r"\bdocument\.(referrer|URL|documentURI)\b"), "document"),
    (re.compile(r"\bdocument\.cookie\b"), "document.cookie"),
    (re.compile(r"\bwindow\.name\b"), "window.name"),
    (re.compile(r"\bURLSearchParams\b"), "URLSearchParams"),
    (re.compile(r"\buseParams\s*\("), "useParams() (router param)"),
    (re.compile(r"\buseSearchParams\s*\("), "useSearchParams() (router query)"),
    (re.compile(r"\buseLocation\s*\("), "useLocation() (router location)"),
    (re.compile(r"\$?route\.(query|params)\b"), "route.query/params (router)"),
    (re.compile(r"\bsearchParams\.get\s*\("), "searchParams.get() (router query)"),
)
_DOM_SANITIZER_NAMES = (
    "DOMPurify.sanitize", "sanitizeHtml", "sanitizeHTML", "escapeHtml",
    "escapeHTML", "encodeURIComponent", "encodeURI", "he.encode",
    "_.escape", "lodash.escape", "validator.escape", "xss",
    "Number", "parseInt", "parseFloat", "Boolean",
)
_IDENT = r"[A-Za-z_$][\w$]*"


def _strip_js_comments(text):
    out, i, n, state = [], 0, len(text), None
    while i < n:
        c = text[i]
        if state in ("'", '"', "`"):
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 2; continue
            if c == state:
                state = None
            i += 1; continue
        if c in ("'", '"', "`"):
            state = c; out.append(c); i += 1; continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                out.append("\n" if text[i] == "\n" else " "); i += 1
            i += 2; continue
        out.append(c); i += 1
    return "".join(out)


def _split_statements(text):
    """Split JS into (start_line, statement) pairs, joining lines while
    bracket depth > 0 or the line ends with a continuation operator."""
    stmts, buf, start, depth = [], [], 1, 0
    for ln, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = ln
        buf.append(line)
        depth += sum(line.count(ch) for ch in "([{") - sum(line.count(ch) for ch in ")]}")
        stripped = line.rstrip()
        cont = depth > 0 or (stripped and stripped[-1] in ",+?:|&=") or stripped.endswith("=>")
        if not cont:
            stmts.append((start, "\n".join(buf))); buf = []; depth = 0
    if buf:
        stmts.append((start, "\n".join(buf)))
    return stmts


def _match_brace(text, open_idx):
    depth, i, state = 0, open_idx, None
    while i < len(text):
        c = text[i]
        if state:
            if c == "\\":
                i += 2; continue
            if c == state:
                state = None
        elif c in ("'", '"', "`"):
            state = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text) - 1


def _split_args(argstr):
    args, buf, depth, state = [], [], 0, None
    for c in argstr:
        if state:
            buf.append(c)
            if c == state:
                state = None
            continue
        if c in ("'", '"', "`"):
            state = c; buf.append(c); continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(buf).strip()); buf = []; continue
        buf.append(c)
    if buf or argstr.strip():
        args.append("".join(buf).strip())
    return args


def _call_args(text, open_idx):
    """open_idx at '('; return (args list, index just past ')')."""
    depth, i, state = 0, open_idx, None
    while i < len(text):
        c = text[i]
        if state:
            if c == "\\":
                i += 2; continue
            if c == state:
                state = None
        elif c in ("'", '"', "`"):
            state = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return _split_args(text[open_idx + 1:i]), i + 1
        i += 1
    return _split_args(text[open_idx + 1:]), len(text)


class _Taint:
    __slots__ = ("source", "path")

    def __init__(self, source, path):
        self.source, self.path = source, path

    def hop(self, desc):
        return _Taint(self.source, self.path + [desc])


class _DomFlow:
    def __init__(self, url):
        self.url = url
        self.findings = []
        self._seen = set()
        self.sanitizer_aliases = set()
        self.functions = {}      # name -> (params, body_stmts, def_line)
        self.summaries = {}      # name -> {"ret_params": set, "ret_source": str|None, "sink_params": {idx: (sink,line)}}

    # -- expression taint -------------------------------------------------
    def _strip_sanitizers(self, expr):
        names = list(_DOM_SANITIZER_NAMES) + sorted(self.sanitizer_aliases)
        for name in names:
            pat = re.compile(re.escape(name) + r"\s*\(")
            while True:
                m = pat.search(expr)
                if not m:
                    break
                _args, end = _call_args(expr, m.end() - 1)
                expr = expr[:m.start()] + "''" + expr[end:]
        return expr

    def expr_taint(self, expr, env):
        if not expr:
            return None
        clean = self._strip_sanitizers(expr)
        # Reduce calls to in-file functions via their summaries first:
        # a helper that sanitizes its return makes clean(tainted) clean,
        # even though the tainted variable appears inside the call.
        for _ in range(8):
            reduced = False
            for fname, summ in self.summaries.items():
                m = re.search(rf"\b{re.escape(fname)}\s*\(", clean)
                if not m:
                    continue
                args, end = _call_args(clean, m.end() - 1)
                call_taint = None
                if summ["ret_source"]:
                    call_taint = _Taint(summ["ret_source"],
                                        [f"source {summ['ret_source']}",
                                         f"returned by {fname}()"])
                else:
                    for idx in summ["ret_params"]:
                        if idx < len(args):
                            at = self.expr_taint(args[idx], env)
                            if at:
                                call_taint = at.hop(f"passed through {fname}()")
                                break
                if call_taint:
                    return call_taint
                clean = clean[:m.start()] + "''" + clean[end:]
                reduced = True
                break
            if not reduced:
                break
        for rx, label in _DOM_SOURCE_RES:
            m = rx.search(clean)
            if m:
                return _Taint(m.group(0), [f"source {m.group(0)}"])
        for var, t in env.items():
            if re.search(rf"\b{re.escape(var)}\b", clean):
                return t
        return None

    # -- sinks -------------------------------------------------------------
    def _fire(self, line, sink, taint, stmt, severity="medium", title=None):
        key = (line, sink, taint.source)
        if key in self._seen:
            return
        self._seen.add(key)
        path = " -> ".join(taint.path + [f"sink {sink} (line {line})"])
        self.findings.append({
            "check": "dom-xss", "severity": severity,
            # Source+sink-specific title: the agent dedupes by
            # (title, target), so distinct flows must not share one
            # generic title or they collapse into a single finding.
            "title": title or f"DOM XSS: {taint.source} reaches {sink} (dataflow-proven)",
            "target": self.url,
            "evidence": f"{self.url} line {line}: {path} :: {stmt.strip()[:180]}",
            "why": "Attacker-controlled data (URL, router state, or cross-origin message) reaches a sink that parses it as HTML or code, executing script in the victim's origin.",
            "fix": "Write text via textContent/createTextNode or framework text interpolation, or sanitize with DOMPurify before any HTML sink; validate event.origin in message handlers."})

    def check_sinks(self, line, stmt, env):
        def t_of(expr):
            return self.expr_taint(expr, env)
        # assignment sinks: el.innerHTML = ..., el.outerHTML, iframe.srcdoc
        for m in re.finditer(r"\.(innerHTML|outerHTML|srcdoc)\s*\+?=\s*(.+)", stmt, re.S):
            t = t_of(m.group(2).rstrip(";"))
            if t:
                self._fire(line, f".{m.group(1)} assignment", t, stmt)
        # React: dangerouslySetInnerHTML={{__html: expr}}
        for m in re.finditer(r"__html\s*:\s*([^,}]+)", stmt):
            t = t_of(m.group(1))
            if t:
                self._fire(line, "dangerouslySetInnerHTML (__html)", t, stmt)
        # Angular trust bypass of tainted data
        for m in re.finditer(r"bypassSecurityTrustHtml\s*\(", stmt):
            args, _e = _call_args(stmt, m.end() - 1)
            if args:
                t = t_of(args[0])
                if t:
                    self._fire(line, "bypassSecurityTrustHtml()", t, stmt)
        # call sinks
        call_sinks = (
            (r"document\.write(?:ln)?\s*\(", "document.write()", 0, "medium"),
            (r"insertAdjacentHTML\s*\(", "insertAdjacentHTML()", 1, "medium"),
            (r"\beval\s*\(", "eval()", 0, "high"),
            (r"\bFunction\s*\(", "Function()", 0, "high"),
            (r"\.(html|append|prepend|after|before|replaceWith)\s*\(", "jQuery HTML insertion", 0, "medium"),
        )
        for pat, label, argi, sev in call_sinks:
            for m in re.finditer(pat, stmt):
                args, _e = _call_args(stmt, m.end() - 1)
                if argi < len(args):
                    t = t_of(args[argi])
                    if t:
                        self._fire(line, label, t, stmt, severity=sev)
        # setTimeout/setInterval with a tainted string (not a function ref)
        for m in re.finditer(r"\bset(Timeout|Interval)\s*\(", stmt):
            args, _e = _call_args(stmt, m.end() - 1)
            if args and not re.match(rf"^\s*(function|\(|{_IDENT}\s*=>)", args[0]):
                t = t_of(args[0])
                if t:
                    self._fire(line, f"set{m.group(1)}() string", t, stmt, severity="high")
        # jQuery $(taintedHtml) constructor parses HTML
        for m in re.finditer(r"\$\s*\(", stmt):
            args, _e = _call_args(stmt, m.end() - 1)
            if args and not args[0].lstrip().startswith(("'", '"', "document", "window", "this")):
                t = t_of(args[0])
                if t:
                    self._fire(line, "$(...) HTML-string constructor", t, stmt)
        # calls into sink-functions: helper(tainted) where helper sinks param
        for fname, summ in self.summaries.items():
            if not summ["sink_params"]:
                continue
            for m in re.finditer(rf"\b{re.escape(fname)}\s*\(", stmt):
                args, _e = _call_args(stmt, m.end() - 1)
                for idx, (sink, sline) in summ["sink_params"].items():
                    if idx < len(args):
                        t = t_of(args[idx])
                        if t:
                            self._fire(line, f"{sink} inside {fname}() (line {sline})",
                                       t.hop(f"argument to {fname}()"), stmt)

    # -- template bindings (HTML / SFC text) --------------------------------
    def check_templates(self, text, env):
        pats = (
            (r"""v-html\s*=\s*"([^"]+)\"""", "Vue v-html binding"),
            (r"""v-html\s*=\s*'([^']+)'""", "Vue v-html binding"),
            (r"""\[innerHTML\]\s*=\s*"([^"]+)\"""", "Angular [innerHTML] binding"),
            (r"\{@html\s+([^}]+)\}", "Svelte {@html} block"),
        )
        for ln, line_text in enumerate(text.splitlines(), 1):
            for pat, label in pats:
                for m in re.finditer(pat, line_text):
                    t = self.expr_taint(m.group(1), env)
                    if t:
                        self._fire(ln, label, t, line_text)

    # -- statement processing ------------------------------------------------
    def process(self, stmts, env, collect=None):
        """Run statements against env (mutated). collect: dict for
        function-summary mode (records return taint)."""
        for line, stmt in stmts:
            s = stmt.strip()
            if not s:
                continue
            # sanitizer alias: const clean = DOMPurify.sanitize / const {sanitize} = DOMPurify
            am = re.match(rf"(?:const|let|var)\s+({_IDENT})\s*=\s*([\w$.]+)\s*;?$", s)
            if am and am.group(2) in _DOM_SANITIZER_NAMES:
                self.sanitizer_aliases.add(am.group(1)); continue
            dm = re.match(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*DOMPurify\s*;?$", s)
            if dm:
                for part in dm.group(1).split(","):
                    name = part.split(":")[-1].strip()
                    if name:
                        self.sanitizer_aliases.add(name)
                continue
            # destructuring: const {a, b: c} = EXPR / const [a, b] = EXPR
            dm = re.match(r"(?:const|let|var)\s*[\{\[]([^}\]]+)[\}\]]\s*=\s*(.+)", s, re.S)
            if dm:
                t = self.expr_taint(dm.group(2).rstrip(";"), env)
                for part in dm.group(1).split(","):
                    name = part.split(":")[-1].split("=")[0].strip()
                    if re.match(rf"^{_IDENT}$", name):
                        if t:
                            env[name] = t.hop(f"{name} destructured (line {line})")
                        else:
                            env.pop(name, None)
                self.check_sinks(line, stmt, env)
                continue
            # return (summary mode)
            if collect is not None:
                rm = re.match(r"return\s+(.+)", s, re.S)
                if rm:
                    t = self.expr_taint(rm.group(1).rstrip(";"), env)
                    if t:
                        collect["returns"].append(t)
                    continue
            # assignment: [const|let|var] name[.prop] (+)= EXPR
            am = re.match(rf"(?:const|let|var)?\s*({_IDENT}(?:\.{_IDENT})*)\s*(\+?=)\s*(.+)", s, re.S)
            if am and not s.startswith(("if", "for", "while", "return")) \
                    and not am.group(3).lstrip().startswith("="):
                lhs, op, rhs = am.group(1), am.group(2), am.group(3).rstrip(";")
                if lhs.split(".")[-1] not in ("innerHTML", "outerHTML", "srcdoc"):
                    t = self.expr_taint(rhs, env)
                    if t:
                        env[lhs] = t.hop(f"{lhs} assigned (line {line})")
                        if "." in lhs:
                            env.setdefault(lhs.split(".")[0], env[lhs])
                    elif op == "=":
                        env.pop(lhs, None)  # clean reassignment kills taint
            self.check_sinks(line, stmt, env)

    # -- function summaries ---------------------------------------------------
    def summarize(self, name, params, body_stmts, def_line):
        summ = {"ret_params": set(), "ret_source": None, "sink_params": {}}
        env = {}
        for i, p in enumerate(params):
            env[p] = _Taint(f"param:{p}", [f"parameter {p} of {name}()"])
        saved, saved_seen = self.findings, self._seen
        self.findings, self._seen = [], set()
        collect = {"returns": []}
        self.process(body_stmts, env, collect=collect)
        inner = self.findings
        self.findings, self._seen = saved, saved_seen
        for f in inner:
            ev = f["evidence"]
            for i, p in enumerate(params):
                if f"param:{p}" in ev or f"parameter {p} of {name}()" in ev:
                    m = re.search(r"sink (.+?) \(line (\d+)\)", ev)
                    summ["sink_params"][i] = (m.group(1) if m else "sink",
                                              int(m.group(2)) if m else def_line)
        for t in collect["returns"]:
            if t.source.startswith("param:"):
                pname = t.source.split(":", 1)[1]
                if pname in params:
                    summ["ret_params"].add(params.index(pname))
            else:
                summ["ret_source"] = t.source
        self.summaries[name] = summ

    # -- postMessage handlers --------------------------------------------------
    def check_postmessage(self, text):
        pat = re.compile(r"(?:addEventListener\s*\(\s*['\"]message['\"]\s*,\s*|onmessage\s*=\s*)")
        for m in pat.finditer(text):
            rest = text[m.end():]
            body, param, hline = None, "event", text.count("\n", 0, m.start()) + 1
            fm = re.match(rf"(?:function\s*{_IDENT}?\s*)?\(\s*({_IDENT})?\s*\)\s*(?:=>)?\s*\{{", rest)
            if fm:
                param = fm.group(1) or "event"
                open_idx = m.end() + fm.end() - 1
                close_idx = _match_brace(text, open_idx)
                body = text[open_idx + 1:close_idx]
            else:
                nm = re.match(rf"({_IDENT})", rest)
                if nm and nm.group(1) in self.functions:
                    params, body_stmts, _dl = self.functions[nm.group(1)]
                    param = params[0] if params else "event"
                    body = "\n".join(s for _l, s in body_stmts)
            if body is None:
                continue
            origin_checked = bool(re.search(
                rf"\b{re.escape(param)}\.origin\b\s*(===|!==|==|!=)|\.origin\b[^\n;]*\b(includes|indexOf|startsWith)\b|allowedOrigins|trustedOrigins",
                body))
            if origin_checked:
                continue  # origin-validated handler: event.data not a source
            env = {f"{param}.data": _Taint("postMessage event.data (no origin check)",
                                            ["source postMessage event.data (handler has no origin validation)"])}
            stmts = [(hline + off, s) for off, (_l, s) in enumerate(_split_statements(body))]
            # env keys with dots: match via member pattern in expr_taint
            self._pm_env = env
            for line, stmt in stmts:
                am = re.match(rf"(?:const|let|var)?\s*({_IDENT}(?:\.{_IDENT})*)\s*(\+?=)\s*(.+)", stmt.strip(), re.S)
                if am:
                    rhs = am.group(3).rstrip(";")
                    t = env.get(f"{param}.data") if re.search(rf"\b{re.escape(param)}\.data\b", rhs) else self.expr_taint(rhs, env)
                    if t:
                        env[am.group(1)] = t.hop(f"{am.group(1)} assigned (line {line})")
                    elif am.group(2) == "=":
                        env.pop(am.group(1), None)
                self.check_sinks(line, stmt, env)


def evaluate_dom_xss(js_text, url):
    """Framework-aware DOM-XSS dataflow scan (v15).

    Flow-sensitive taint tracking from URL/router/postMessage sources
    to HTML/code sinks, through assignments, destructuring, template
    literals and helper functions, with sanitizer modeling (aliases,
    numeric coercion) and framework sinks (React/Vue/Angular/Svelte/
    jQuery). Returns finding dicts carrying the full taint path."""
    if not js_text:
        return []
    flow = _DomFlow(url)
    text = _strip_js_comments(js_text)
    # extract function definitions; blank their bodies for the main pass
    main = text
    fn_pat = re.compile(
        rf"(?:function\s+({_IDENT})\s*\(([^)]*)\)\s*\{{)"
        rf"|(?:(?:const|let|var)\s+({_IDENT})\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>\s*\{{)")
    spans = []
    for m in fn_pat.finditer(text):
        name = m.group(1) or m.group(3)
        raw_params = m.group(2) if m.group(1) else m.group(4)
        params = [p.split("=")[0].strip() for p in (raw_params or "").split(",") if p.strip()]
        open_idx = m.end() - 1
        close_idx = _match_brace(text, open_idx)
        body = text[open_idx + 1:close_idx]
        def_line = text.count("\n", 0, m.start()) + 1
        flow.functions[name] = (params, _split_statements(body), def_line)
        spans.append((m.start(), close_idx + 1))
    for a, b in sorted(spans, reverse=True):
        main = main[:a] + " " * (b - a) + main[b:]
    # summaries to a bounded fixpoint (helpers calling helpers)
    for _round in range(3):
        before = {k: (frozenset(v["ret_params"]), v["ret_source"], dict(v["sink_params"]))
                  for k, v in flow.summaries.items()}
        for name, (params, body_stmts, def_line) in flow.functions.items():
            flow.summarize(name, params, body_stmts, def_line)
        after = {k: (frozenset(v["ret_params"]), v["ret_source"], dict(v["sink_params"]))
                 for k, v in flow.summaries.items()}
        if before == after:
            break
    env = {}
    flow.process(_split_statements(main), env)
    flow.check_postmessage(text)
    flow.check_templates(js_text, env)
    # inline event.data source (legacy pattern: sink referencing event.data
    # outside an extracted handler) — only when no handler was analyzed
    return flow.findings


def check_dom_xss(base):
    """Fetch the page + same-origin scripts and run the DOM-XSS scan."""
    base = base.rstrip("/")
    findings = []
    status, _h, body = http_get(base + "/", timeout=6)
    if status != 200:
        return findings
    findings += evaluate_dom_xss(body, base + "/")
    from .discovery import extract_script_srcs
    for src in extract_script_srcs(base, body)[:8]:
        s, _h2, js = http_get_large(src)
        if s == 200 and js:
            findings += evaluate_dom_xss(js, src)
    return findings


PP_CONVENTIONAL = ("/api/profile", "/api/settings", "/api/user",
                   "/api/account", "/profile", "/settings")


def _pp_marker_inherited(body, marker):
    """True when marker appears as an inherited/top-level key, not as
    a stored '__proto__' echo. Non-JS stores (e.g. Python dicts) keep
    '__proto__' as a literal key and echo it back — that is stored
    data, not prototype pollution (S2 eval FP). JS pollution surfaces
    the marker as a plain key on fresh objects with no '__proto__'
    wrapper."""
    if not body or marker not in body:
        return False
    if '"__proto__"' in body:
        return False
    try:
        doc = json.loads(body)
    except Exception:
        return marker in body
    def has_key(obj):
        if isinstance(obj, dict):
            return marker in obj or any(has_key(v) for v in obj.values())
        if isinstance(obj, list):
            return any(has_key(v) for v in obj)
        return False
    return has_key(doc)


def check_prototype_pollution(base, routes=None):
    """Prototype pollution with read-back proof: POST a __proto__
    marker, then read back; claim only if the marker materializes as
    an inherited key (not a stored '__proto__' echo) where the
    pre-pollution control had none."""
    findings = []
    base = base.rstrip("/")
    marker = "aegisops_pp_7f3a"
    candidates = list(PP_CONVENTIONAL)
    for r in (routes or []):
        if r["method"] in ("POST", "PUT", "PATCH") and r["path"] not in candidates:
            candidates.append(r["path"])
    for path in candidates[:12]:
        url = base + path
        s0, _h0, before = http_get(url, timeout=5)
        if s0 == 0 or marker in (before or ""):
            continue
        payload = json.dumps({"__proto__": {marker: "polluted"},
                              "aegisops": "probe"})
        s1, _h1, _b1 = http_send(url, "POST", payload,
                                 {"Content-Type": "application/json"}, timeout=5)
        if s1 == 0 or s1 == 404:
            continue
        s2, _h2, after = http_get(url, timeout=5)
        if s2 == 200 and _pp_marker_inherited(after, marker):
            findings.append({
                "check": "prototype-pollution", "severity": "high",
                "title": f"Prototype pollution: __proto__ marker persisted on fresh objects ({path})",
                "target": url,
                "evidence": f"POST {{\"__proto__\": {{\"{marker}\": \"polluted\"}}}} then GET {path} contains '{marker}' (absent in pre-pollution control)",
                "why": "Polluted Object.prototype defaults flow into authorization checks, template rendering, and option merges — auth bypass and RCE chains start here.",
                "fix": "Reject __proto__/constructor/prototype keys on merge; use Object.create(null) maps or schema-validated assignments."})
    return findings


TAKEOVER_FINGERPRINTS = (
    (".s3.amazonaws.com", "NoSuchBucket"),
    (".s3-website", "NoSuchBucket"),
    ("github.io", "There isn't a GitHub Pages site here"),
    ("herokuapp.com", "No such app"),
    ("herokudns.com", "No such app"),
    ("azurewebsites.net", "404 Web Site not found"),
    ("cloudapp.net", "404 Web Site not found"),
    ("netlify.app", "Not Found - Request ID"),
    ("surge.sh", "project not found"),
    ("bitbucket.io", "Repository not found"),
    ("ghost.io", "The thing you were looking for is no longer here"),
    ("wpengine.com", "The site you were looking for couldn't be found"),
    ("pantheonsite.io", "The gods are wise"),
    ("fastly.net", "Fastly error: unknown domain"),
    ("readthedocs.io", "not found"),
)


def _doh_cname(host):
    """CNAME via DNS-over-HTTPS (Cloudflare). Returns target or None.
    Replaceable in tests via module attribute DOH_RESOLVER."""
    if DOH_RESOLVER is not None:
        return DOH_RESOLVER(host)
    from urllib.parse import quote
    url = f"https://cloudflare-dns.com/dns-query?name={quote(host)}&type=CNAME"
    status, _h, body = http_get(url, timeout=6)
    if status != 200:
        return None
    try:
        data = json.loads(body)
    except Exception:
        return None
    for ans in data.get("Answer") or []:
        if ans.get("type") == 5:
            return (ans.get("data") or "").rstrip(".")
    return None


DOH_RESOLVER = None


def evaluate_takeover(host, cname, body):
    """Pure verdict: dangling CNAME to a known service + that service's
    unclaimed-site fingerprint. Both legs required."""
    if not cname:
        return None
    low_cname = cname.lower()
    for suffix, fingerprint in TAKEOVER_FINGERPRINTS:
        if suffix in low_cname and fingerprint.lower() in (body or "").lower():
            return {"host": host, "cname": cname, "service": suffix,
                    "fingerprint": fingerprint}
    return None


def _registrable(host):
    parts = (host or "").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def check_subdomain_takeover(base, initial_body=""):
    """Dangling-CNAME takeover: hostnames the target itself references
    (page + scripts, same registrable domain) whose CNAME points at a
    claimable service that answers with its unclaimed fingerprint."""
    findings = []
    base = base.rstrip("/")
    from urllib.parse import urlparse
    base_host = urlparse(base).hostname or ""
    body = initial_body
    if not body:
        _s, _h, body = http_get(base + "/", timeout=6)
    hosts = set()
    for m in re.findall(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", body or ""):
        h = m.lower()
        if h != base_host and _registrable(h) == _registrable(base_host):
            hosts.add(h)
    from .discovery import extract_script_srcs
    for src in extract_script_srcs(base, body)[:4]:
        s, _h2, js = http_get(src, timeout=6)
        if s == 200:
            for m in re.findall(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", js or ""):
                h = m.lower()
                if h != base_host and _registrable(h) == _registrable(base_host):
                    hosts.add(h)
    for host in sorted(hosts)[:20]:
        cname = _doh_cname(host)
        if not cname:
            continue
        s, _h3, resp = http_get(f"https://{host}/", timeout=6)
        if s == 0:
            s, _h3, resp = http_get(f"http://{host}/", timeout=6)
        verdict = evaluate_takeover(host, cname, resp)
        if verdict:
            findings.append({
                "check": "subdomain-takeover", "severity": "high",
                "title": f"Dangling CNAME subdomain takeover surface: {host}",
                "target": f"https://{host}/",
                "evidence": f"{host} CNAME -> {cname} ({verdict['service']}); service answers unclaimed fingerprint '{verdict['fingerprint']}'",
                "why": "Anyone can register the unclaimed service resource and serve content from a trusted subdomain — cookie theft, phishing, and CSP bypass follow.",
                "fix": "Remove the dangling DNS record or re-claim the service resource; audit DNS for orphaned CNAMEs."})
    return findings
