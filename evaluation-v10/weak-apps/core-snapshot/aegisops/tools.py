"""AegisOps agent tools: perception + action primitives (stdlib only)."""
import json, re, socket, ssl, threading, time, urllib.request, urllib.error
from datetime import datetime, timezone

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
_REPLAY_MISSES = []
_SEED = None

def set_seed(seed):
    global _SEED
    _SEED = seed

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
    """Headers -> dict, preserving duplicate Set-Cookie (joined with ', ')."""
    out = {}
    if msg is None:
        return out
    for k, v in msg.items():
        if k.lower() == "set-cookie" and "Set-Cookie" in out:
            out["Set-Cookie"] = out["Set-Cookie"] + ", " + v
        elif k.lower() == "set-cookie":
            out["Set-Cookie"] = v
        else:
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

def http_get(url, timeout=8):
    replayed = _replay_lookup("GET", url, "")
    if replayed is not None:
        return replayed
    _throttle(url)
    hdrs = {"User-Agent": "AegisOps-Agent/1.0"}
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(65536).decode("utf-8", "replace")
            _record("GET", url, hdrs, "", r.status, _headers_dict(r.headers), body)
            return r.status, _headers_dict(r.headers), body
    except urllib.error.HTTPError as e:
        _record("GET", url, hdrs, "", e.code, _headers_dict(e.headers), "")
        return e.code, _headers_dict(e.headers), ""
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
    opener = urllib.request.build_opener() if follow_redirects else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(65536).decode("utf-8", "replace")
            _record(method, url, hdrs, "", r.status, _headers_dict(r.headers), body)
            return r.status, _headers_dict(r.headers), body
    except urllib.error.HTTPError as e:
        _record(method, url, hdrs, "", e.code, _headers_dict(e.headers), "")
        return e.code, _headers_dict(e.headers), ""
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
        if "'unsafe-inline'" in script_src:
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

def check_exposed_paths(base):
    findings = []
    base = base.rstrip("/")
    for path in EXPOSED_PATHS:
        status, _, body = http_get(base + path, timeout=5)
        if status == 200 and body and "404" not in body[:200]:
            findings.append({"check": "exposed-files", "severity": "critical",
                             "title": f"Sensitive file publicly reachable: {path}",
                             "target": base + path,
                             "evidence": f"HTTP 200, {len(body)} bytes served",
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
    deprecated = [v for v in ("TLSv1", "TLSv1.1") if versions.get(v)]
    if deprecated:
        findings.append({"check": "tls", "severity": "medium",
                         "title": f"Deprecated TLS version(s) offered: {', '.join(deprecated)}",
                         "target": host,
                         "evidence": f"protocol matrix: " + ", ".join(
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

def _tls_handshake(host, port, version=None, verify=True):
    """One handshake attempt. Returns (ok, cert_dict|None, negotiated|None)."""
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    if version is not None:
        const = _TLS_CONSTANTS[version]
        ctx.minimum_version = const
        ctx.maximum_version = const
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert() if verify else {}
                return True, cert, ss.version()
    except Exception:
        return False, None, None

def _cert_name(cert, field):
    parts = []
    for rdn in cert.get(field, ()):
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts)

def _hostname_matches(cert, host):
    sans = [v for kind, v in cert.get("subjectAltName", ()) if kind == "DNS"]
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
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                return _decode_cert_der(der) if der else {}
    except Exception:
        return {}

_TLS_OBS_LOG = []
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
    ok, cert, negotiated = _tls_handshake(host, port)
    if not ok:
        # Verified handshake failed (e.g. self-signed): retry unverified to
        # still observe the protocol matrix, and report what we can prove.
        ok_u, _c, negotiated_u = _tls_handshake(host, port, verify=False)
        if not ok_u:
            return [{"check": "tls", "severity": "info",
                     "title": "TLS check inconclusive", "target": host,
                     "evidence": "handshake failed (verified and unverified)",
                     "why": "Could not complete handshake.",
                     "fix": "Verify manually."}]
        versions = {}
        for v in TLS_VERSIONS:
            offered, _c2, _n = _tls_handshake(host, port, version=v, verify=False)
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
        offered, _c2, _n = _tls_handshake(host, port, version=v, verify=False)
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

def _osv_querybatch(queries):
    """OSV batch query through the evidence/replay transport."""
    url = "https://api.osv.dev/v1/querybatch"
    payload = json.dumps({"queries": queries})
    hdrs = {"Content-Type": "application/json", "User-Agent": "AegisOps-Agent/1.0"}
    replayed = _replay_lookup("POST", url, payload, hdrs)
    if replayed is not None:
        status, _h, body = replayed
        if status != 200:
            raise RuntimeError(f"OSV replay status {status}")
        return json.loads(body)
    # Retry transient network failures (proxy blips): 3 attempts, backoff.
    last_exc = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, data=payload.encode(), headers=hdrs)
            with urllib.request.urlopen(req, timeout=25) as r:
                body = r.read().decode()
                _record("POST", url, hdrs, payload, r.status, dict(r.headers), body)
                return json.loads(body)
        except Exception as e:  # noqa: BLE001 - retried, then surfaced honestly
            last_exc = e
            _record("POST", url, hdrs, payload, 0, {},
                    f"OSV request failed (attempt {attempt + 1}/3): {type(e).__name__}: {e}")
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
    raise last_exc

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
                sev = "high"
                for s in (vuln.get("severity") or []):
                    try:
                        score = float(s.get("score", 0))
                        sev = ("critical" if score >= 9 else "high" if score >= 7
                               else "medium" if score >= 4 else "low")
                    except Exception:
                        pass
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
        findings.append({"check": "dependencies", "severity": "info",
                         "title": "OSV lookup unavailable", "target": "osv.dev",
                         "evidence": str(e)[:120], "why": "Network/API error.",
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
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+!-]+)", line)
        if m:
            pkgs.append((m.group(1), m.group(2), "PyPI"))
    return pkgs

def check_cookies(url, headers):
    findings = []
    raw = headers.get("Set-Cookie") or headers.get("set-cookie")
    if not raw:
        return findings
    low = raw.lower()
    name = raw.split("=", 1)[0].strip()
    if "secure" not in low and url.startswith("https://"):
        findings.append({"check": "cookies", "severity": "medium",
                         "title": f"Cookie '{name}' missing Secure flag", "target": url,
                         "evidence": raw[:120],
                         "why": "Cookies without Secure can leak over plaintext HTTP.",
                         "fix": "Set Secure on all cookies served over HTTPS."})
    if "httponly" not in low:
        findings.append({"check": "cookies", "severity": "medium",
                         "title": f"Cookie '{name}' missing HttpOnly flag", "target": url,
                         "evidence": raw[:120],
                         "why": "Script-readable cookies turn any XSS into session theft.",
                         "fix": "Set HttpOnly on session/auth cookies."})
    if "samesite" not in low:
        findings.append({"check": "cookies", "severity": "low",
                         "title": f"Cookie '{name}' missing SameSite attribute", "target": url,
                         "evidence": raw[:120],
                         "why": "Missing SameSite weakens CSRF defenses.",
                         "fix": "Set SameSite=Lax (or Strict for auth cookies)."})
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
        findings.append({"check": "cors", "severity": "medium",
                         "title": "CORS allows any origin (*)", "target": url,
                         "evidence": "Access-Control-Allow-Origin: *",
                         "why": "Wildcard CORS exposes response data to every website.",
                         "fix": "Restrict Access-Control-Allow-Origin to trusted origins."})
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

def check_directory_listing(base):
    findings = []
    base = base.rstrip("/")
    for path in ("/files/", "/static/", "/uploads/"):
        status, _, body = http_get(base + path, timeout=5)
        if status == 200 and ("Index of" in body or "Directory listing" in body):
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
    if status != 200:
        return [{"check": "security-txt", "severity": "low",
                 "title": "No security.txt disclosure contact", "target": base,
                 "evidence": f"GET /.well-known/security.txt -> HTTP {status}",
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

def check_security_txt(base):
    base = base.rstrip("/")
    status, _, body = http_get(base + "/.well-known/security.txt", timeout=5)
    return evaluate_security_txt(base, status, body)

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
    if "set-cookie" in lower and ("public" in cc or "max-age" in cc):
        findings.append({"check": "cache", "severity": "medium",
                         "title": "Authenticated response marked cacheable", "target": url,
                         "evidence": f"Cache-Control: {cc} with Set-Cookie present",
                         "why": "Shared caches may store and replay private responses.",
                         "fix": "Send Cache-Control: private, no-store on authenticated responses."})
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
        with urllib.request.urlopen(req, timeout=timeout) as r:
            resp_body = r.read(65536).decode("utf-8", "replace")
            _record(method, url, hdrs, body or b"", r.status, _headers_dict(r.headers), resp_body)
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
    cacheable = "public" in cc or "max-age" in cc
    if status == 200 and POISON_HOST in body and cacheable:
        findings.append({"check": "cache-key", "severity": "high",
                         "title": "Unkeyed X-Forwarded-Host reflected in cacheable response (cache poisoning)",
                         "target": base + "/",
                         "evidence": f"X-Forwarded-Host: {POISON_HOST} reflected in body; Cache-Control: {cc}; Vary: {vary or '(absent)'}",
                         "why": "Attacker-controlled host is baked into a shared-cacheable page; one poisoned response is served to all visitors (stored XSS / redirect / defacement at scale).",
                         "fix": "Ignore X-Forwarded-Host unless from a trusted proxy; key the cache on it or send Vary: X-Forwarded-Host; never mark host-reflecting pages public."})
    if cacheable and "set-cookie" in lower and "cookie" not in vary.lower():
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
        pii = any("@" in b for b in bodies.values())
        wstatus, _, _ = http_send(f"{base}/api/orders/1001", method="PUT",
                                  data="{}", headers={"Content-Type": "application/json"},
                                  timeout=5)
        write_open = wstatus not in (401, 403)
        sev = "critical" if (write_open and pii) else "high"
        findings.append({"check": "idor-bac", "severity": sev,
                         "title": "Unauthenticated IDOR: sequential order objects readable"
                                  + (" and writable" if write_open else ""),
                         "target": base + "/api/orders/{id}",
                         "evidence": f"GET /api/orders/1001 and /1002 -> 200 unauthenticated, distinct bodies"
                                     + (" containing email PII" if pii else "")
                                     + f"; PUT /api/orders/1001 -> HTTP {wstatus}",
                         "why": "Anyone can enumerate other customers' orders by incrementing the id; write access turns disclosure into tampering.",
                         "fix": "Require authentication and per-object ownership checks on every verb (read and write); use unguessable ids as defense-in-depth, never as the control."})
    return findings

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
    p1, _, _ = http_send(f"{base}/api/orders/{oid}/pay", method="POST", data="{}", timeout=5)
    p2, _, _ = http_send(f"{base}/api/orders/{oid}/pay", method="POST", data="{}", timeout=5)
    if p1 == 200 and p2 == 200:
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
    results = []
    barrier = threading.Barrier(4)
    # Fresh single-use code per run; seed-pinned under deterministic replay.
    code = f"RACE10-{_SEED}" if _SEED is not None else f"RACE10-{int(time.time() * 1000) % 100000000}"
    shared_records = []
    def redeem():
        barrier.wait(timeout=5)
        with recording_into(shared_records):
            s, _, _ = http_send(base + "/api/coupons/redeem", method="POST",
                                data=json.dumps({"code": code}),
                                headers={"Content-Type": "application/json"}, timeout=6)
        results.append(s)
    threads = [threading.Thread(target=redeem) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    extend_current_recording(shared_records)
    wins = results.count(200)
    if wins > 1:
        return [{"check": "race", "severity": "high",
                 "title": f"Race condition: single-use coupon redeemed {wins} times concurrently",
                 "target": base + "/api/coupons/redeem",
                 "evidence": f"4 concurrent redeems -> {wins} x HTTP 200 (expected exactly 1)",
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
    """Server-side template injection canary: {{7*7}} must stay literal."""
    findings = []
    base = base.rstrip("/")
    from urllib.parse import quote
    for payload in ("{{7*7}}", "${7*7}"):
        status, _, body = http_get(base + "/greet?name=" + quote(payload), timeout=5)
        if status == 200 and "49" in body and payload not in body:
            findings.append({"check": "template-injection", "severity": "high",
                             "title": "Server-side template injection (expression evaluated)",
                             "target": base + "/greet?name=",
                             "evidence": f"{payload} rendered as 49",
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
            if s == 200 and "Admin" in body:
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
    if s in (301, 302, 303, 307, 308) and "example.com" in loc:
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

def check_jwt_none(base):
    """JWT alg=none: an unsigned token must never authenticate as admin."""
    base = base.rstrip("/")
    token = _b64url({"alg": "none", "typ": "JWT"}) + "." + \
        _b64url({"sub": "aegisops-probe", "role": "admin"}) + "."
    status, _, body = http_request(base + "/api/profile",
                                   headers={"Authorization": f"Bearer {token}"}, timeout=5)
    if status == 200 and '"admin"' in body:
        return [{"check": "jwt-none", "severity": "critical",
                 "title": "JWT alg=none accepted: unsigned token authenticates as admin",
                 "target": base + "/api/profile",
                 "evidence": f"alg=none token (role=admin) -> HTTP 200 {body[:120]}",
                 "why": "If the verifier trusts the token's own alg header, anyone mints an admin token with no key at all — full authentication bypass.",
                 "fix": "Pin the expected algorithm server-side (e.g. HS256/RS256), verify the signature in constant time, and reject alg=none and missing signatures."}]
    return []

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

def check_mass_assignment(base):
    """Mass assignment: profile update must ignore privileged fields."""
    base = base.rstrip("/")
    payload = json.dumps({"name": "aegisops-probe", "role": "admin", "is_admin": True})
    status, _, body = http_send(base + "/api/profile/update", method="POST",
                                data=payload,
                                headers={"Content-Type": "application/json"}, timeout=5)
    if status == 200 and ('"admin"' in body or '"is_admin": true' in body):
        return [{"check": "mass-assignment", "severity": "high",
                 "title": "Mass assignment: profile update accepts privileged role fields",
                 "target": base + "/api/profile/update",
                 "evidence": f"POST {{name, role:admin, is_admin:true}} -> HTTP 200 {body[:140]}",
                 "why": "Binding request fields straight onto the user record lets any user self-promote to admin — privilege escalation without an exploit chain.",
                 "fix": "Bind only an explicit allowlist of fields per endpoint (e.g. name); set role/is_admin exclusively through admin-only paths."}]
    return []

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
    if status == 200 and "__schema" in body and '"types"' in body:
        sensitive = "Admin" in body or "PasswordReset" in body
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

def check_monitoring_signals(url, headers):
    base = url.rstrip("/")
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
            if any(hint in path.lower() for hint in SENSITIVE_ROBOTS_HINTS):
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
                 "/api/swagger.json", "/v3/api-docs")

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
    if status == 200 and ("swagger" in body.lower() or "openapi" in body.lower()):
        return [{"check": "openapi-exposure", "severity": "medium",
                 "title": "API documentation UI publicly served (/api/docs)",
                 "target": base + "/api/docs",
                 "evidence": "GET /api/docs -> 200 Swagger/OpenAPI UI",
                 "why": "Interactive API docs disclose the full endpoint map and invite unauthenticated exploration.",
                 "fix": "Gate API docs behind authentication in production."}]
    return []

ERROR_SIGNATURES = ("traceback (most recent call last)", "stack trace",
                    "at java.", "system.exception", "fatal error:",
                    "warning: ", "parse error", "sql syntax", "ora-",
                    "microsoft ole db", "pg_query", "mysql_fetch")

def evaluate_error_body(base, status, body):
    """Pure verbose-error evaluator: stack traces / internals in error pages."""
    text = (body or "").lower()
    hits = [sig for sig in ERROR_SIGNATURES if sig in text]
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
