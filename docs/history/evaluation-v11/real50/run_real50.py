"""AegisOps v10 evaluation track A — 50 real sites, PASSIVE ONLY.

Runs AegisAgent(passive=True, parallel=1) sequentially over 50 diverse
public sites (>=0.7s pause between sites), archives raw per-site JSON,
then independently re-verifies EVERY finding with fresh fetches (raw
headers incl. all Set-Cookie values, security.txt, TLS via the same
proxy transport HTTPS uses) and labels it TP or FP.

TP/FP definition (stated in all outputs): TP = the factual claim is
supported by the raw response (header truly absent / weak value truly
present / cookie flag truly missing / file truly absent / TLS property
truly observed). FP = claim unsupported by raw evidence. Policy-judgment
findings (e.g. missing Permissions-Policy) count TP when factually
absent. Semantic overclaims (e.g. "CSP allows inline" when a nonce makes
browsers ignore 'unsafe-inline', "authenticated cacheable" when the
response is Cache-Control: private, "no security.txt" when the legacy
/security.txt is valid, posture claims drawn from a bot-block page or a
failed connection) are FP because the claim as worded is unsupported.

No active probing: one GET for posture + security.txt GET(s) + TLS
handshakes only. Publishes nothing.

Usage: python3 run_real50.py [--reuse-raw] [--limit N]
Outputs (this directory): raw/<slug>.json, real50-results.json,
real50-adjudication.json, REAL50.md
"""
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
sys.path.insert(0, str(PROJECT))
from aegisops.agent import AegisAgent  # noqa: E402

UA = "AegisOps-Agent/1.0"
PAUSE_S = 2.0  # >= 0.7s between sites (task requirement); 3s used because
# this vantage's egress proxy degrades under sustained request bursts
GENERATED = datetime.now(timezone.utc).strftime("%Y-%m-%d")

# (name, category, url) — 50 primary sites.
SITES = [
    # gov (8)
    ("USA.gov", "gov", "https://www.usa.gov"),
    ("GOV.UK", "gov", "https://www.gov.uk"),
    ("Canada.ca", "gov", "https://www.canada.ca"),
    ("NASA", "gov", "https://www.nasa.gov"),
    ("NIST", "gov", "https://www.nist.gov"),
    ("European Union", "gov", "https://european-union.europa.eu"),
    ("India.gov.in", "gov", "https://www.india.gov.in"),
    ("Australia.gov.au", "gov", "https://www.australia.gov.au"),
    # edu (8)
    ("MIT", "edu", "https://www.mit.edu"),
    ("Harvard", "edu", "https://www.harvard.edu"),
    ("Stanford", "edu", "https://www.stanford.edu"),
    ("Oxford", "edu", "https://www.ox.ac.uk"),
    ("Cambridge", "edu", "https://www.cam.ac.uk"),
    ("UC Berkeley", "edu", "https://www.berkeley.edu"),
    ("ETH Zurich", "edu", "https://ethz.ch"),
    ("University of Tokyo", "edu", "https://www.u-tokyo.ac.jp"),
    # commerce (8)
    ("Amazon", "commerce", "https://www.amazon.com"),
    ("eBay", "commerce", "https://www.ebay.com"),
    ("Etsy", "commerce", "https://www.etsy.com"),
    ("Shopify", "commerce", "https://www.shopify.com"),
    ("IKEA", "commerce", "https://www.ikea.com"),
    ("Target", "commerce", "https://www.target.com"),
    ("Walmart", "commerce", "https://www.walmart.com"),
    ("Booking.com", "commerce", "https://www.booking.com"),
    # news (7)
    ("BBC", "news", "https://www.bbc.com"),
    ("Reuters", "news", "https://www.reuters.com"),
    ("AP News", "news", "https://apnews.com"),
    ("The Guardian", "news", "https://www.theguardian.com"),
    ("The New York Times", "news", "https://www.nytimes.com"),
    ("Al Jazeera", "news", "https://www.aljazeera.com"),
    ("DW", "news", "https://www.dw.com"),
    # dev tools (10)
    ("GitHub", "dev", "https://github.com"),
    ("GitLab", "dev", "https://gitlab.com"),
    ("Stack Overflow", "dev", "https://stackoverflow.com"),
    ("MDN Web Docs", "dev", "https://developer.mozilla.org"),
    ("Python.org", "dev", "https://www.python.org"),
    ("Node.js", "dev", "https://nodejs.org"),
    ("npm", "dev", "https://www.npmjs.com"),
    ("PyPI", "dev", "https://pypi.org"),
    ("Docker", "dev", "https://www.docker.com"),
    ("Kubernetes", "dev", "https://kubernetes.io"),
    # standards / open bodies (7)
    ("W3C", "standards", "https://www.w3.org"),
    ("IETF", "standards", "https://www.ietf.org"),
    ("ICANN", "standards", "https://www.icann.org"),
    ("ISO", "standards", "https://www.iso.org"),
    ("Unicode", "standards", "https://www.unicode.org"),
    ("Apache Software Foundation", "standards", "https://www.apache.org"),
    ("GNU", "standards", "https://www.gnu.org"),
    # reference + ours (2)
    ("Wikipedia", "reference", "https://www.wikipedia.org"),
    ("AegisOps demo site (ours)", "ours", "https://2t2ot.github.io/aegisops/"),
]

# Category-matched reserves, used only if a primary site is blocked /
# unreachable and 50 measured sites are still needed.
RESERVES = [
    ("IRS", "gov", "https://www.irs.gov"),
    ("Weather.gov", "gov", "https://www.weather.gov"),
    ("University of Toronto", "edu", "https://www.utoronto.ca"),
    ("National University of Singapore", "edu", "https://www.nus.edu.sg"),
    ("Best Buy", "commerce", "https://www.bestbuy.com"),
    ("Newegg", "commerce", "https://www.newegg.com"),
    ("Costco", "commerce", "https://www.costco.com"),
    ("France 24", "news", "https://www.france24.com"),
    ("Euronews", "news", "https://www.euronews.com"),
    ("Cloudflare", "dev", "https://www.cloudflare.com"),
    ("Mozilla", "dev", "https://www.mozilla.org"),
    ("PHP.net", "dev", "https://www.php.net"),
    ("Debian", "standards", "https://www.debian.org"),
    ("Kernel.org", "standards", "https://www.kernel.org"),
    ("example.com", "reference", "https://example.com"),
    # Extended reserves (added after a service restart interrupted the run
    # at 36/50 primaries with 22 measured; proxy timeouts made the first
    # reserve pool too small to guarantee 50 measured sites).
    ("WHO", "gov", "https://www.who.int"),
    ("United Nations", "gov", "https://www.un.org"),
    ("World Bank", "gov", "https://www.worldbank.org"),
    ("Princeton", "edu", "https://www.princeton.edu"),
    ("Yale", "edu", "https://www.yale.edu"),
    ("Columbia", "edu", "https://www.columbia.edu"),
    ("Netflix", "commerce", "https://www.netflix.com"),
    ("Spotify", "commerce", "https://www.spotify.com"),
    ("Adobe", "commerce", "https://www.adobe.com"),
    ("NPR", "news", "https://www.npr.org"),
    ("CNN", "news", "https://www.cnn.com"),
    ("PBS", "news", "https://www.pbs.org"),
    ("Microsoft", "dev", "https://www.microsoft.com"),
    ("Apple", "dev", "https://www.apple.com"),
    ("PostgreSQL", "dev", "https://www.postgresql.org"),
    ("EFF", "standards", "https://www.eff.org"),
    ("OpenStreetMap", "standards", "https://www.openstreetmap.org"),
    ("Internet Archive", "standards", "https://archive.org"),
    ("DuckDuckGo", "reference", "https://duckduckgo.com"),
]

BOT_MARKERS = ("captcha", "verify you are human", "are you a robot",
               "attention required", "cf-challenge", "challenge-platform",
               "please enable javascript and cookies", "bot detection",
               "access denied", "request blocked", "unusual traffic")


def slugify(name, url):
    host = urlparse(url).hostname or name
    return re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-")


def classify(status, body, error=""):
    """measured | blocked | unreachable | http_error"""
    if status == 0:
        return "unreachable"
    low = (body or "").lower()
    if status in (401, 403, 407, 429, 503) and (
            any(m in low for m in BOT_MARKERS) or status in (403, 429, 503)):
        return "blocked"
    if 200 <= status < 400:
        return "measured"
    return "http_error"


# ---------------------------------------------------------------------------
# Agent run (raw archive)
# ---------------------------------------------------------------------------

def run_agent_site(name, category, url):
    """One passive AegisAgent run; retry once if the main GET failed (status 0)."""
    attempts = []
    result = None
    agent = None
    runtime = 0.0
    for attempt in (1, 2):
        t0 = time.time()
        agent = AegisAgent([url], log=lambda *_: None, passive=True, parallel=1)
        result = agent.run()
        runtime = time.time() - t0
        main_status = 0
        for rec in agent.exchanges:
            if rec.get("method") == "GET" and rec.get("url") == url:
                main_status = rec.get("status", 0)
                break
        attempts.append({"attempt": attempt, "main_status": main_status,
                         "runtime_s": round(runtime, 2)})
        if main_status != 0:
            break
        if attempt < 2:
            time.sleep(5.0)
    exchanges = agent.exchanges if agent else []
    main_rec = next((r for r in exchanges
                     if r.get("method") == "GET" and r.get("url") == url), {})
    findings = []
    for f in (result or {}).get("findings", []):
        findings.append({k: f.get(k) for k in
                         ("check", "severity", "title", "target", "evidence",
                          "why", "fix", "priority", "source", "owasp", "cwe")
                         if k in f})
    raw = {
        "site": name, "category": category, "url": url,
        "mode": "passive", "parallel": 1,
        "score": (result or {}).get("score"),
        "runtime_s": round(runtime, 2),
        "attempts": attempts,
        "http_status": main_rec.get("status", 0),
        "headers_snapshot": main_rec.get("response_headers", {}),
        "probe_timings": (result or {}).get("probeTimings", []),
        "findings": findings,
        "exchanges": exchanges,
    }
    raw["site_status_agent"] = classify(
        raw["http_status"], main_rec.get("response_body", ""))
    return raw


# ---------------------------------------------------------------------------
# Independent adjudication fetches (fresh, raw, duplicate-preserving)
# ---------------------------------------------------------------------------

class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append({"status": code, "from": req.full_url,
                           "location": newurl,
                           "headers": _raw_items(headers)})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _raw_items(msg):
    if msg is None:
        return []
    try:
        return [[k, v] for k, v in msg.raw_items()]
    except Exception:
        return [[k, v] for k, v in msg.items()]


def fetch(url, timeout=9, retries=1, body_cap=65536):
    """Fresh GET preserving duplicate headers + redirect chain. Never raises."""
    last = None
    for attempt in range(retries + 1):
        recorder = _RedirectRecorder()
        opener = urllib.request.build_opener(recorder)
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with opener.open(req, timeout=timeout) as r:
                body = r.read(body_cap).decode("utf-8", "replace")
                return {"url": url, "final_url": r.geturl(), "status": r.status,
                        "redirect_chain": recorder.chain,
                        "raw_headers": _raw_items(r.headers),
                        "body": body, "error": ""}
        except urllib.error.HTTPError as e:
            try:
                body = e.read(65536).decode("utf-8", "replace")
            except Exception:
                body = ""
            return {"url": url, "final_url": e.geturl(), "status": e.code,
                    "redirect_chain": recorder.chain,
                    "raw_headers": _raw_items(e.headers),
                    "body": body, "error": ""}
        except Exception as e:  # URLError / timeout / ssl
            last = {"url": url, "final_url": url, "status": 0,
                    "redirect_chain": recorder.chain, "raw_headers": [],
                    "body": "", "error": f"{type(e).__name__}: {e}"[:200]}
            if attempt < retries:
                time.sleep(2.0)
    return last


def get_all(raw_headers, name):
    return [v for k, v in raw_headers if k.lower() == name.lower()]


def parse_cookies(raw_headers):
    """Per-cookie attribute parse (independent of the tool's substring check)."""
    cookies = []
    for value in get_all(raw_headers, "Set-Cookie"):
        parts = value.split(";")
        first = parts[0].strip()
        cname = first.split("=", 1)[0].strip() if "=" in first else first
        attrs = {}
        for part in parts[1:]:
            part = part.strip()
            if not part:
                continue
            if "=" in part:
                k, v = part.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            else:
                attrs[part.lower()] = True
        cookies.append({"name": cname, "raw": value[:300], "attrs": attrs,
                        "secure": "secure" in attrs,
                        "httponly": "httponly" in attrs,
                        "samesite": attrs.get("samesite")})
    return cookies


def parse_csp(value):
    directives = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def effective_script_src(csp_values):
    """Per-header effective script-src (script-src else default-src)."""
    out = []
    for value in csp_values:
        d = parse_csp(value)
        out.append(d.get("script-src", d.get("default-src")))
    return out


def parse_security_txt_fields(body):
    fields = {}
    known = ("contact", "expires", "encryption", "acknowledgments",
             "preferred-languages", "canonical", "policy", "hiring")
    for line in (body or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key in known:
            fields.setdefault(key, []).append(value.strip())
    return fields


def parse_expires(raw):
    raw = (raw or "").strip()
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00").replace("z", "+00:00"))
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None


def looks_like_html(headers, body):
    ctype = " ".join(get_all(headers, "Content-Type")).lower()
    head = (body or "").lstrip()[:200].lower()
    return "text/html" in ctype or head.startswith(("<!doctype", "<html"))


# --- TLS observation via proxy CONNECT (the transport HTTPS actually uses) ---

def _proxy_endpoint():
    proxies = urllib.request.getproxies()
    proxy = proxies.get("https") or proxies.get("http")
    if not proxy:
        return None
    p = urlparse(proxy if "://" in proxy else "http://" + proxy)
    return p


def _connect_tunnel(host, port, timeout=8):
    p = _proxy_endpoint()
    if p is None:
        return socket.create_connection((host, port), timeout=timeout), "direct"
    sock = socket.create_connection((p.hostname, p.port or 3128), timeout=timeout)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if p.username:
        import base64
        cred = base64.b64encode(
            f"{p.username}:{p.password or ''}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {cred}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    status_line = resp.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    if " 200 " not in status_line:
        sock.close()
        raise ConnectionError(f"proxy CONNECT failed: {status_line[:80]}")
    return sock, "proxy-connect"


_TLS_CONSTANTS = {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
                  "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}


def _handshake(host, port=443, version=None, verify=True):
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    if version is not None:
        ctx.minimum_version = _TLS_CONSTANTS[version]
        ctx.maximum_version = _TLS_CONSTANTS[version]
    try:
        sock, _transport = _connect_tunnel(host, port)
        with sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert() if verify else {}
                return True, cert, ss.version(), ""
    except Exception as e:
        return False, None, None, f"{type(e).__name__}: {e}"[:160]


def _cert_name(cert, field):
    parts = []
    for rdn in (cert or {}).get(field, ()):
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts)


def hostname_matches(cert, host):
    sans = [(k, v) for k, v in (cert or {}).get("subjectAltName", ())]
    dns = [v for k, v in sans if k == "DNS"]
    ips = [v for k, v in sans if k == "IP Address"]
    if host in ips:
        return True
    names = dns
    if not names:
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


def _decode_der(der):
    try:
        import base64
        import tempfile
        pem = ("-----BEGIN CERTIFICATE-----\n"
               + base64.encodebytes(der).decode()
               + "-----END CERTIFICATE-----\n")
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as fh:
            fh.write(pem)
            fh.flush()
            return ssl._ssl._test_decode_cert(fh.name)
    except Exception:
        return {}


def _unverified_cert(host, port=443):
    ctx = ssl._create_unverified_context()
    try:
        sock, _t = _connect_tunnel(host, port)
        with sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                return _decode_der(der) if der else {}
    except Exception:
        return {}


def parse_cert_date(raw):
    # getpeercert format e.g. 'Jan  1 00:00:00 2027 GMT' (space-padded day)
    collapsed = re.sub(r"\s+", " ", (raw or "").strip())
    try:
        return datetime.strptime(collapsed, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
    except Exception:
        return None


def tls_observe(host, port=443, probe_deprecated=False):
    transport = "proxy-connect" if _proxy_endpoint() else "direct"
    obs = {"host": host, "transport": transport, "versions": {},
           "negotiated": None, "days_to_expiry": None, "not_after": "",
           "self_signed": False, "hostname_match": None, "errors": {}}
    ok, cert, negotiated, err = _handshake(host, port, verify=True)
    if not ok:
        obs["errors"]["verified"] = err
        cert = _unverified_cert(host, port)
        ok_u, _c, neg_u, err_u = _handshake(host, port, verify=False)
        negotiated = neg_u
        if not ok_u:
            obs["errors"]["unverified"] = err_u
    obs["negotiated"] = negotiated
    # TLSv1/TLSv1.1 pinned handshakes only when the tool claimed deprecated
    # TLS for this site (the claim then needs direct re-verification);
    # otherwise verified + 1.2/1.3 observations settle every TLS verdict.
    versions_to_probe = ("TLSv1.2", "TLSv1.3") + \
        (("TLSv1", "TLSv1.1") if probe_deprecated else ())
    for v in versions_to_probe:
        offered, _c, _n, e = _handshake(host, port, version=v, verify=False)
        if not offered and v == "TLSv1.3" and obs["versions"].get("TLSv1.2"):
            # One retry: a transient proxy failure must not read as "1.3 refused".
            time.sleep(1.0)
            offered, _c, _n, e = _handshake(host, port, version=v, verify=False)
        obs["versions"][v] = offered
        if not offered and e:
            obs["errors"][v] = e
    cert = cert or {}
    obs["not_after"] = cert.get("notAfter", "")
    exp = parse_cert_date(obs["not_after"])
    if exp is not None:
        obs["days_to_expiry"] = (exp - datetime.now(timezone.utc)).days
    issuer = _cert_name(cert, "issuer")
    subject = _cert_name(cert, "subject")
    obs["issuer"] = issuer
    obs["subject"] = subject
    obs["self_signed"] = bool(cert) and issuer == subject and issuer != ""
    obs["hostname_match"] = hostname_matches(cert, host) if cert else None
    obs["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:12]
    return obs


# ---------------------------------------------------------------------------
# Adjudication: one verdict per finding
# ---------------------------------------------------------------------------

def _short(value, n=140):
    value = str(value or "")
    return value if len(value) <= n else value[:n] + "…"


def adjudicate_site(raw, obs):
    """obs: {main, security_txt, security_txt_legacy, security_txt_tool_url, tls}.
    Returns (verdicts, fn_notes). Each verdict mirrors the raw finding."""
    verdicts = []
    fn_notes = []
    main = obs["main"]
    status = main["status"]
    site_status = classify(status, main["body"])
    headers = main["raw_headers"]
    cookies = parse_cookies(headers)
    csp_values = get_all(headers, "Content-Security-Policy")
    frame_ancestors = any("frame-ancestors" in parse_csp(v) for v in csp_values)
    tls = obs["tls"]
    st = obs["security_txt"]
    st_legacy = obs["security_txt_legacy"]
    st_fields = parse_security_txt_fields(st["body"]) if st["status"] == 200 else {}
    st_legacy_fields = (parse_security_txt_fields(st_legacy["body"])
                        if st_legacy["status"] == 200 else {})
    st_is_html = st["status"] == 200 and looks_like_html(st["raw_headers"], st["body"])
    legacy_valid = st_legacy["status"] == 200 and "contact" in st_legacy_fields \
        and not looks_like_html(st_legacy["raw_headers"], st_legacy["body"])

    def blocked_reason():
        if site_status == "unreachable":
            return (f"no HTTP response on fresh fetch ({main['error'] or 'status 0'}); "
                    "posture claim unsupported")
        if site_status == "blocked":
            return (f"fresh fetch returned HTTP {status} bot-block/challenge page, "
                    "not the site's normal response; posture claim unsupported")
        return (f"fresh fetch returned HTTP {status} error response, "
                "not a normal page response; posture claim unsupported")

    for f in raw["findings"]:
        check = f.get("check", "")
        title = f.get("title", "")
        verdict, reason, proof = "FP", "", ""

        if title.startswith("Probe '") and title.endswith("errored"):
            verdict = "FP"
            reason = ("probe raised an exception; a tool/environment failure is "
                      "not evidence about the site")
            proof = _short(f.get("evidence", ""))
        elif check in ("security-headers", "info-leak", "cookies", "cache") \
                and site_status != "measured":
            verdict = "FP"
            reason = blocked_reason()
            proof = f"fresh fetch HTTP {status}"
        elif check == "security-headers" and title.startswith("Missing ") \
                and title.endswith(" header"):
            name = title[len("Missing "):-len(" header")]
            values = get_all(headers, name)
            if values:
                verdict = "FP"
                reason = f"{name} is present on the fresh fetch"
                proof = f"{name}: {_short(values[0])}"
            elif name == "Strict-Transport-Security" and _hsts_in_chain(main):
                verdict = "FP"
                reason = ("HSTS absent on final response but sent on an HTTPS "
                          "redirect hop for this host (browsers store that policy)")
                proof = _hsts_in_chain(main)
            else:
                verdict = "TP"
                reason = f"{name} absent from the fresh response headers"
                proof = f"no {name} among {len(headers)} raw header lines"
                if name == "X-Frame-Options" and frame_ancestors:
                    reason += (" (CSP frame-ancestors is present and mitigates "
                               "clickjacking; counted TP under the stated "
                               "factual-absence definition)")
        elif check == "security-headers" and "unsafe-inline" in title:
            eff = effective_script_src(csp_values)
            mitigated = any(
                any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                    or t == "'strict-dynamic'" for t in (src or []))
                for src in eff)
            allows = bool(eff) and all(src and "'unsafe-inline'" in src for src in eff)
            if allows and not mitigated:
                verdict = "TP"
                reason = "every CSP header's effective script-src contains 'unsafe-inline' with no nonce/hash mitigation"
            elif allows and mitigated:
                verdict = "FP"
                reason = ("'unsafe-inline' is present but a nonce/hash/'strict-dynamic' "
                          "token is also present, so CSP2+ browsers ignore "
                          "'unsafe-inline'; inline scripts are not allowed")
            else:
                verdict = "FP"
                reason = "effective script-src does not allow 'unsafe-inline' under all CSP headers"
            proof = " | ".join(_short(v, 110) for v in csp_values) or "no CSP header"
        elif check == "security-headers" and "unsafe-eval" in title:
            eff = effective_script_src(csp_values)
            allows = bool(eff) and all(src and "'unsafe-eval'" in src for src in eff)
            verdict = "TP" if allows else "FP"
            reason = ("every CSP header's effective script-src contains 'unsafe-eval'"
                      if allows else
                      "effective script-src does not allow 'unsafe-eval' under all CSP headers")
            proof = " | ".join(_short(v, 110) for v in csp_values) or "no CSP header"
        elif check == "security-headers" and "wildcard" in title:
            eff = effective_script_src(csp_values)
            allows = bool(eff) and all(src and "*" in src for src in eff)
            verdict = "TP" if allows else "FP"
            reason = ("every CSP header's effective script-src contains the bare '*' token"
                      if allows else
                      "effective script-src is not wildcard under all CSP headers")
            proof = " | ".join(_short(v, 110) for v in csp_values) or "no CSP header"
        elif check == "security-headers" and "neither default-src" in title:
            restricts = any(("default-src" in parse_csp(v) or "script-src" in parse_csp(v))
                            for v in csp_values)
            verdict = "FP" if restricts else "TP"
            reason = ("a CSP header does restrict scripts (default-src/script-src present)"
                      if restricts else
                      "no CSP header sets default-src or script-src")
            proof = " | ".join(_short(v, 110) for v in csp_values) or "no CSP header"
        elif check == "security-headers" and "HSTS max-age too short" in title:
            hsts = get_all(headers, "Strict-Transport-Security")
            first = hsts[0] if hsts else ""
            m = re.search(r"max-age\s*=\s*(\d+)", first, re.I)
            if m and int(m.group(1)) < 15552000:
                verdict = "TP"
                reason = f"first HSTS header max-age={m.group(1)}s (< 180 days)"
            else:
                verdict = "FP"
                reason = "first HSTS header max-age is not below 180 days"
            proof = f"Strict-Transport-Security: {_short(first)}"
        elif check == "security-headers" and "HSTS missing includeSubDomains" in title:
            hsts = get_all(headers, "Strict-Transport-Security")
            first = hsts[0] if hsts else ""
            has = "includesubdomains" in first.lower()
            verdict = "FP" if has else "TP"
            reason = ("first HSTS header includes includeSubDomains" if has else
                      "first HSTS header lacks includeSubDomains")
            proof = f"Strict-Transport-Security: {_short(first)}"
        elif check == "security-headers" and "X-Content-Type-Options" in title:
            values = get_all(headers, "X-Content-Type-Options")
            tokens = [t.strip().lower() for v in values for t in v.split(",") if t.strip()]
            effective_nosniff = bool(tokens) and all(t == "nosniff" for t in tokens)
            verdict = "FP" if effective_nosniff else "TP"
            reason = ("X-Content-Type-Options tokens are all 'nosniff'" if effective_nosniff
                      else "X-Content-Type-Options value is not 'nosniff'")
            proof = f"X-Content-Type-Options: {_short(' | '.join(values))}"
        elif check == "security-headers" and "Referrer-Policy is unsafe-url" in title:
            values = get_all(headers, "Referrer-Policy")
            tokens = [t.strip().lower() for v in values for t in v.split(",") if t.strip()]
            recognized = ("no-referrer", "no-referrer-when-downgrade", "origin",
                          "origin-when-cross-origin", "same-origin", "strict-origin",
                          "strict-origin-when-cross-origin", "unsafe-url")
            effective = next((t for t in reversed(tokens) if t in recognized), "")
            verdict = "TP" if effective == "unsafe-url" else "FP"
            reason = (f"effective Referrer-Policy (last recognized token) is '{effective}'")
            proof = f"Referrer-Policy: {_short(' | '.join(values))}"
        elif check == "security-headers" and "X-Frame-Options has" in title:
            values = get_all(headers, "X-Frame-Options")
            value = (values[0].strip().upper() if values else "")
            ineffective = value not in ("DENY", "SAMEORIGIN")
            verdict = "TP" if ineffective else "FP"
            reason = (f"X-Frame-Options value '{value}' is not DENY/SAMEORIGIN"
                      if ineffective else "X-Frame-Options value is effective")
            if ineffective and frame_ancestors:
                reason += (" (CSP frame-ancestors present and overrides XFO; "
                           "counted TP under the weak-value-present definition)")
            proof = f"X-Frame-Options: {_short(' | '.join(values))}"
        elif check == "info-leak":
            values = get_all(headers, "X-Powered-By")
            verdict = "TP" if values else "FP"
            reason = ("X-Powered-By present on fresh fetch" if values
                      else "X-Powered-By absent on fresh fetch")
            proof = f"X-Powered-By: {_short(values[0]) if values else '(absent)'}"
        elif check == "cookies":
            m = re.search(r"Cookie '([^']+)' missing (\w+)", title)
            cname = m.group(1) if m else ""
            flag = (m.group(2).lower() if m else "")
            named = [c for c in cookies if c["name"] == cname]
            if not named:
                verdict = "FP"
                reason = f"no Set-Cookie named '{cname}' on the fresh fetch"
                proof = f"cookies present: {[c['name'] for c in cookies]}"
            else:
                lacks = any(not c[flag] if flag in ("secure", "httponly")
                            else c["samesite"] is None for c in named)
                verdict = "TP" if lacks else "FP"
                reason = (f"cookie '{cname}' attribute parse shows no {flag} attribute"
                          if lacks else
                          f"cookie '{cname}' does carry the {flag} attribute")
                proof = _short(named[0]["raw"])
        elif check == "cache":
            cc_values = get_all(headers, "Cache-Control")
            cc = ", ".join(cc_values).lower()
            directives = {}
            for part in cc.split(","):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    directives[k.strip()] = v.strip().strip('"')
                elif part:
                    directives[part] = True
            def _int(key):
                try:
                    return int(directives.get(key, 0))
                except Exception:
                    return 0
            shared_cacheable = ("public" in directives or _int("s-maxage") > 0
                                or _int("max-age") > 0)
            if "private" in directives or "no-store" in directives:
                shared_cacheable = False
            has_cookie = bool(cookies)
            if shared_cacheable and has_cookie:
                verdict = "TP"
                reason = ("response is shared-cacheable (public/s-maxage/max-age>0, "
                          "no private/no-store) and sets cookies: "
                          + ", ".join(c["name"] for c in cookies))
            else:
                verdict = "FP"
                bits = []
                if "private" in directives:
                    bits.append("Cache-Control contains private (shared caches excluded)")
                if "no-store" in directives:
                    bits.append("Cache-Control contains no-store")
                if not shared_cacheable and "private" not in directives \
                        and "no-store" not in directives:
                    bits.append("no public/s-maxage/max-age>0 directive")
                if not has_cookie:
                    bits.append("no Set-Cookie on fresh fetch")
                reason = "; ".join(bits) or "shared-cacheable + Set-Cookie not both present"
            proof = f"Cache-Control: {_short(', '.join(cc_values))}"
        elif check == "security-txt" and title == "No security.txt disclosure contact":
            if legacy_valid:
                verdict = "FP"
                reason = ("legacy /security.txt is valid (HTTP 200 with Contact); "
                          "the tool only checks /.well-known/security.txt")
                proof = f"GET /security.txt -> 200, Contact: {_short(st_legacy_fields.get('contact', [''])[0])}"
            elif st["status"] in (404, 410) and st_legacy["status"] in (404, 410):
                verdict = "TP"
                reason = "both /.well-known/security.txt and /security.txt return 404/410"
                proof = f"well-known HTTP {st['status']}, legacy HTTP {st_legacy['status']}"
            elif st["status"] == 200 and not st_is_html and "contact" in st_fields:
                verdict = "FP"
                reason = "well-known security.txt is valid on fresh fetch"
                proof = f"Contact: {_short(st_fields.get('contact', [''])[0])}"
            elif obs.get("security_txt_tool_url") and \
                    obs["security_txt_tool_url"]["status"] == 200 and \
                    st["status"] != 200:
                verdict = "FP"
                reason = "tool-URL fetch disagrees with origin-root fetch (path handling)"
                proof = f"tool URL HTTP {obs['security_txt_tool_url']['status']}, origin HTTP {st['status']}"
            else:
                verdict = "FP"
                reason = (f"existence not proven absent: well-known HTTP {st['status']}"
                          f" ({st['error'] or 'blocked/error'}), legacy HTTP {st_legacy['status']}")
                proof = f"well-known HTTP {st['status']}, legacy HTTP {st_legacy['status']}"
        elif check == "security-txt" and "no Contact field" in title:
            if st_is_html:
                verdict = "FP"
                reason = ("HTTP 200 body is an HTML fallback page, not a security.txt; "
                          "the file is absent rather than present-without-Contact")
                proof = f"Content-Type: {_short(' '.join(get_all(st['raw_headers'], 'Content-Type')))}"
            elif st["status"] == 200 and "contact" not in st_fields:
                verdict = "TP"
                reason = f"security.txt parses with fields {sorted(st_fields)} and no Contact"
                proof = _short(st["body"].replace("\n", " "), 160)
            elif st["status"] == 200:
                verdict = "FP"
                reason = "Contact field present on fresh fetch"
                proof = f"Contact: {_short(st_fields.get('contact', [''])[0])}"
            else:
                verdict = "FP"
                reason = f"security.txt fetch returned HTTP {st['status']}; claim unsupported"
                proof = st["error"] or f"HTTP {st['status']}"
        elif check == "security-txt" and "missing Expires" in title:
            if st_is_html:
                verdict = "FP"
                reason = "HTTP 200 body is an HTML fallback page, not a security.txt"
                proof = f"Content-Type: {_short(' '.join(get_all(st['raw_headers'], 'Content-Type')))}"
            elif st["status"] == 200 and "expires" not in st_fields:
                verdict = "TP"
                reason = "security.txt has no Expires field"
                proof = f"fields present: {sorted(st_fields)}"
            elif st["status"] == 200:
                verdict = "FP"
                reason = "Expires field present on fresh fetch"
                proof = f"Expires: {_short(st_fields.get('expires', [''])[0])}"
            else:
                verdict = "FP"
                reason = f"security.txt fetch returned HTTP {st['status']}; claim unsupported"
                proof = st["error"] or f"HTTP {st['status']}"
        elif check == "security-txt" and "Expires date has passed" in title:
            expires = parse_expires(st_fields.get("expires", [""])[0]) \
                if st_fields.get("expires") else None
            if expires is not None and expires < datetime.now(timezone.utc):
                verdict = "TP"
                reason = f"Expires {st_fields['expires'][0]} is in the past"
            else:
                verdict = "FP"
                reason = "Expires is not in the past on fresh fetch"
            proof = f"Expires: {_short(st_fields.get('expires', ['(none)'])[0])}"
        elif check == "tls" and "Deprecated TLS" in title:
            deprecated = [v for v in ("TLSv1", "TLSv1.1") if tls["versions"].get(v)]
            verdict = "TP" if deprecated else "FP"
            reason = (f"fresh TLS matrix offers {', '.join(deprecated)} via {tls['transport']}"
                      if deprecated else
                      f"fresh TLS matrix refuses TLSv1/TLSv1.1 via {tls['transport']}")
            proof = ", ".join(f"{v}={'offered' if tls['versions'].get(v) else 'refused'}"
                              for v in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"))
        elif check == "tls" and "TLS 1.3 not offered" in title:
            if tls["versions"].get("TLSv1.3"):
                verdict = "FP"
                reason = "TLSv1.3 handshake succeeds on fresh observation"
            elif tls["versions"].get("TLSv1.2"):
                verdict = "TP"
                reason = "TLSv1.2 succeeds but TLSv1.3 is refused on fresh observation"
            else:
                verdict = "FP"
                reason = "no TLS version succeeded; TLS 1.3 absence not proven"
            proof = ", ".join(f"{v}={'offered' if tls['versions'].get(v) else 'refused'}"
                              for v in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"))
        elif check == "tls" and ("certificate EXPIRED" in title or "certificate expires" in title):
            days = tls["days_to_expiry"]
            if days is None:
                verdict = "FP"
                reason = "certificate expiry could not be observed fresh"
            elif "EXPIRED" in title:
                verdict = "TP" if days < 0 else "FP"
                reason = f"fresh certificate days_to_expiry={days}"
            elif "< 45-day" in title:
                verdict = "TP" if 21 <= days < 45 else "FP"
                reason = f"fresh certificate days_to_expiry={days} (claimed 21-44 window)"
            else:
                verdict = "TP" if 0 <= days < 21 else "FP"
                reason = f"fresh certificate days_to_expiry={days} (claimed <21 window)"
            proof = f"notAfter: {tls['not_after']}"
        elif check == "tls" and "Self-signed" in title:
            verdict = "TP" if tls["self_signed"] else "FP"
            reason = ("fresh leaf issuer == subject" if tls["self_signed"]
                      else "fresh leaf issuer != subject (CA-issued)")
            proof = f"issuer: {_short(tls.get('issuer', ''))}"
        elif check == "tls" and "hostname mismatch" in title:
            verdict = "TP" if tls["hostname_match"] is False else "FP"
            reason = (f"fresh certificate SANs {tls['sans']} do not cover {tls['host']}"
                      if tls["hostname_match"] is False else
                      "fresh certificate covers the hostname")
            proof = f"SANs: {_short(', '.join(tls['sans']))}"
        elif check == "tls" and "inconclusive" in title:
            tls_works = tls["negotiated"] is not None or status != 0
            if tls_works:
                verdict = "FP"
                reason = (f"TLS is conclusive fresh: negotiated {tls['negotiated']} via "
                          f"{tls['transport']} (main GET HTTP {status}); the tool's "
                          "direct-socket handshake ignores the proxy transport")
            else:
                verdict = "TP"
                reason = "fresh TLS observation also failed via proxy transport"
            proof = f"negotiated: {tls['negotiated']}, errors: {_short(json.dumps(tls['errors']), 160)}"
        else:
            verdict = "FP"
            reason = f"no adjudication rule matched check={check}; claim treated as unsupported"
            proof = _short(f.get("evidence", ""))

        if main.get("snapshot_fallback") and check in (
                "security-headers", "info-leak", "cookies", "cache"):
            reason += (" [fresh fetch failed after retries; verdict from the "
                       "archived agent raw snapshot]")
        verdicts.append({"site": raw["site"], "url": raw["url"], "check": check,
                         "title": title, "severity": f.get("severity", ""),
                         "verdict": verdict, "reason": reason,
                         "agent_evidence": _short(f.get("evidence", ""), 200),
                         "adjudication_proof": proof})

    # --- FN notes: issues visible fresh that the tool did not report ---
    reported_cookie_flags = set()
    for f in raw["findings"]:
        m = re.search(r"Cookie '([^']+)' missing (\w+)", f.get("title", ""))
        if m:
            reported_cookie_flags.add((m.group(1), m.group(2).lower()))
    if site_status == "measured":
        for c in cookies:
            for flag, present in (("secure", c["secure"]), ("httponly", c["httponly"]),
                                  ("samesite", c["samesite"] is not None)):
                if not present and (c["name"], flag) not in reported_cookie_flags:
                    fn_notes.append(f"cookie '{c['name']}' missing {flag} not reported "
                                    "(tool examines only the first cookie name / substring)")
            if (c["samesite"] or "").lower() == "none" and not c["secure"]:
                fn_notes.append(f"cookie '{c['name']}' SameSite=None without Secure "
                                "not reported")
        if len(csp_values) > 1:
            fn_notes.append(f"{len(csp_values)} Content-Security-Policy headers present; "
                            "tool keeps only the last (dict overwrite)")
        if len(get_all(headers, "Strict-Transport-Security")) > 1:
            fn_notes.append("multiple Strict-Transport-Security headers; tool keeps "
                            "only the last, browsers use the first")
        eff = effective_script_src(csp_values)
        if csp_values and eff and all(s and "'unsafe-inline'" in s for s in eff) and \
                not any(f.get("title") == "CSP allows 'unsafe-inline' scripts"
                        for f in raw["findings"]):
            fn_notes.append("CSP 'unsafe-inline' present fresh but not reported "
                            "(multi-header / parse divergence)")
        cc_lower = ", ".join(get_all(headers, "Cache-Control")).lower()
        if cookies and ("public" in cc_lower or "max-age" in cc_lower) and \
                not any(f.get("check") == "cache" for f in raw["findings"]):
            fn_notes.append("cacheable response with Set-Cookie not reported "
                            "(possible case-sensitive 'public' miss)")
        if tls["versions"].get("TLSv1.2") and not tls["versions"].get("TLSv1.3") and \
                not any(f.get("title") == "TLS 1.3 not offered" for f in raw["findings"]):
            fn_notes.append("TLS 1.3 not offered fresh but not reported "
                            "(tool TLS transport inconclusive)")
        deprecated = [v for v in ("TLSv1", "TLSv1.1") if tls["versions"].get(v)]
        if deprecated and not any("Deprecated TLS" in f.get("title", "")
                                  for f in raw["findings"]):
            fn_notes.append(f"deprecated TLS {deprecated} offered fresh but not reported "
                            "(tool TLS transport inconclusive)")
    return verdicts, fn_notes


def _hsts_in_chain(main):
    final_host = urlparse(main["final_url"]).hostname
    for hop in main["redirect_chain"]:
        if urlparse(hop["from"]).scheme != "https":
            continue
        if urlparse(hop["from"]).hostname != final_host:
            continue
        values = get_all(hop["headers"], "Strict-Transport-Security")
        if values:
            return f"HSTS on redirect hop {hop['from']}: {_short(values[0])}"
    return ""


def observe_site(raw):
    """Fresh adjudication observations for one site (passive fetches only)."""
    url = raw["url"]
    # Extra fresh-fetch retries: this vantage's proxy times out transiently,
    # and a transport timeout must not be mistaken for site evidence.
    main = fetch(url, body_cap=16384, retries=2)
    main["snapshot_fallback"] = False
    if main["status"] == 0 and raw.get("http_status"):
        # Fresh transport failed after retries but the agent's archived raw
        # exchange captured a real response. Adjudicate header/cookie/cache
        # claims against that archived snapshot (disclosed per finding)
        # rather than letting vantage transport noise decide verdicts.
        rec = next((r for r in raw.get("exchanges", [])
                    if r.get("method") == "GET" and r.get("url") == url
                    and r.get("status")), {})
        if rec:
            main = {"url": url, "final_url": url, "status": rec["status"],
                    "redirect_chain": [],
                    "raw_headers": [[k, v] for k, v in
                                    (rec.get("response_headers") or {}).items()],
                    "body": rec.get("response_body", ""),
                    "error": f"fresh fetch failed ({main['error']}); archived agent snapshot used",
                    "snapshot_fallback": True}
    time.sleep(0.5)
    parsed = urlparse(main["final_url"] or url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    st = fetch(origin + "/.well-known/security.txt", retries=1)
    if st["status"] == 0:
        tool_st_url = url.rstrip("/") + "/.well-known/security.txt"
        if tool_st_url == origin + "/.well-known/security.txt":
            rec = next((r for r in raw.get("exchanges", [])
                        if r.get("method") == "GET"
                        and r.get("url") == tool_st_url), None)
            if rec is not None:
                st = {"url": tool_st_url, "final_url": tool_st_url,
                      "status": rec.get("status", 0), "redirect_chain": [],
                      "raw_headers": [[k, v] for k, v in
                                      (rec.get("response_headers") or {}).items()],
                      "body": rec.get("response_body", ""),
                      "error": "fresh fetch failed; archived agent snapshot used"}
    st_fields_now = parse_security_txt_fields(st["body"]) if st["status"] == 200 else {}
    st_valid = st["status"] == 200 and "contact" in st_fields_now \
        and not looks_like_html(st["raw_headers"], st["body"])
    if st_valid:
        # Legacy file cannot change any verdict when the canonical file is valid.
        st_legacy = {"url": origin + "/security.txt", "final_url": origin + "/security.txt",
                     "status": -1, "redirect_chain": [], "raw_headers": [], "body": "",
                     "error": "not fetched: canonical security.txt valid"}
    else:
        st_legacy = fetch(origin + "/security.txt", retries=1)
    tool_url = url.rstrip("/") + "/.well-known/security.txt"
    st_tool = None
    if tool_url != origin + "/.well-known/security.txt":
        st_tool = fetch(tool_url, retries=1)
    host = parsed.hostname or urlparse(url).hostname or ""
    probe_deprecated = any("Deprecated TLS" in f.get("title", "")
                           for f in raw.get("findings", []))
    tls = tls_observe(host, probe_deprecated=probe_deprecated) if host \
        else {"host": "", "versions": {}, "errors": {}}
    return {"main": main, "security_txt": st, "security_txt_legacy": st_legacy,
            "security_txt_tool_url": st_tool, "tls": tls,
            "site_status": classify(main["status"], main["body"])}


def slim_observation(obs):
    def slim_fetch(f):
        if f is None:
            return None
        if "body_head" in f and "body" not in f:  # already slim (checkpoint resume)
            return f
        return {"url": f["url"], "final_url": f["final_url"], "status": f["status"],
                "error": f["error"], "redirect_chain": f["redirect_chain"],
                "raw_headers": f["raw_headers"],
                "body_head": f["body"][:600]}
    return {"site_status": obs["site_status"],
            "main": slim_fetch(obs["main"]),
            "security_txt": slim_fetch(obs["security_txt"]),
            "security_txt_legacy": slim_fetch(obs["security_txt_legacy"]),
            "security_txt_tool_url": slim_fetch(obs["security_txt_tool_url"]),
            "tls": obs["tls"]}


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

DEFINITION = ("TP = the factual claim is supported by the raw response (header truly "
              "absent / weak value truly present / cookie flag truly missing / file "
              "truly absent / TLS property truly observed). FP = claim unsupported by "
              "raw evidence. Policy-judgment findings (e.g. missing Permissions-Policy) "
              "count TP when factually absent. Semantic overclaims (CSP 'allows' inline "
              "despite a nonce, 'authenticated cacheable' despite Cache-Control: private, "
              "'no security.txt' despite a valid legacy /security.txt, posture claims from "
              "a bot-block page or failed connection, 'TLS inconclusive' when TLS "
              "demonstrably works) are FP because the claim as worded is unsupported.")


def precision(tp, fp):
    return round(100.0 * tp / (tp + fp), 2) if (tp + fp) else None


def fp_taxonomy(all_verdicts):
    """Group FPs by probe + cause keyword."""
    rows = {}
    for v in all_verdicts:
        if v["verdict"] != "FP":
            continue
        reason = v["reason"].lower()
        if "bot-block" in reason or "no http response" in reason or "error response" in reason:
            cause = "posture claim drawn from blocked/failed/error response"
        elif "tls is conclusive" in reason:
            cause = "tool TLS transport ignores proxy (direct socket fails, TLS actually works)"
        elif "legacy /security.txt is valid" in reason:
            cause = "legacy /security.txt not checked by tool"
        elif "html fallback" in reason:
            cause = "HTML 200 fallback treated as a present security.txt"
        elif "existence not proven absent" in reason:
            cause = "blocked/error security.txt fetch overclaimed as absent"
        elif "nonce/hash" in reason:
            cause = "CSP 'unsafe-inline' ignored by browsers when nonce/hash present"
        elif "private" in reason or "no-store" in reason:
            cause = "Cache-Control private/no-store ignored by cache check"
        elif "redirect hop" in reason:
            cause = "HSTS sent on HTTPS redirect hop, absent on final response"
        elif "is present on the fresh fetch" in reason or "does carry" in reason:
            cause = "header/flag present fresh (edge variance or duplicate-header last-wins)"
        elif "probe raised" in reason:
            cause = "probe exception reported as a site finding"
        elif "no adjudication rule" in reason:
            cause = "unmatched finding shape"
        else:
            cause = "claim contradicted by fresh raw evidence"
        key = (v["check"], cause)
        rows.setdefault(key, []).append(v)
    return rows


def build_fixes(all_verdicts, all_fn_notes):
    """FP fixes for core: only bugs evidenced by this run's FPs/FNs."""
    fixes = []
    fp_reasons = " | ".join(v["reason"].lower() for v in all_verdicts if v["verdict"] == "FP")
    fn_text = " | ".join(all_fn_notes).lower()

    if "tls is conclusive" in fp_reasons:
        fixes.append({
            "title": "TLS probe ignores the proxy transport (direct socket fails in proxied environments)",
            "bug": ("aegisops/tools.py::check_tls / _tls_handshake use socket.create_connection "
                    "directly, ignoring HTTPS_PROXY. In any proxied egress environment the direct "
                    "handshake fails (here: WRONG_VERSION_NUMBER from the intercepting egress) while "
                    "HTTPS via proxy CONNECT succeeds, so every site gets a spurious "
                    "'TLS check inconclusive' info finding and real TLS properties (1.3, expiry, "
                    "deprecated versions) go unmeasured."),
            "patch": ("In _tls_handshake/_tls_cert_unverified, open the socket through an HTTP CONNECT "
                      "tunnel when urllib.request.getproxies() yields an https proxy (parse host/port + "
                      "Proxy-Authorization), else direct. Additionally, in AegisAgent.perceive, suppress "
                      "the inconclusive finding when the initial HTTPS GET returned a status (TLS "
                      "demonstrably negotiated) and instead record negotiated-version evidence."),
            "test": ("tests/test_v10_tls_proxy.py: stub a local CONNECT proxy + TLS server (demo/tls_target.py); "
                     "with HTTPS_PROXY set, check_tls returns version-matrix findings (no inconclusive); "
                     "unit-test evaluate path where GET status != 0 suppresses inconclusive.")})
    if "bot-block" in fp_reasons or "no http response" in fp_reasons:
        fixes.append({
            "title": "Posture findings emitted for unreachable / bot-blocked responses",
            "bug": ("AegisAgent.perceive runs header/cookie/cache probes against whatever http_get "
                    "returned, including status 0 (headers={}) and 403/429/503 challenge pages. "
                    "Status 0 yields six 'Missing header' findings plus 'No security.txt' for a site "
                    "that was never observed; a challenge page's headers describe the WAF, not the site."),
            "patch": ("In perceive(), if the initial GET status == 0, emit one info finding "
                      "'Target unreachable' and skip header/cookie/cache/security-txt probes (TLS may "
                      "still be attempted). If status in (401,403,429,503) and the body matches bot/"
                      "challenge markers, emit one info 'Response appears bot-blocked; posture not "
                      "measured' and skip posture probes."),
            "test": ("tests/test_v10_reachability.py: loopback server returning 403 + captcha body and a "
                     "closed port; passive run yields exactly the single info finding and zero "
                     "security-headers findings in both cases.")})
    if "legacy /security.txt" in fp_reasons or "html fallback" in fp_reasons \
            or "existence not proven absent" in fp_reasons:
        fixes.append({
            "title": "security.txt check: legacy path, HTML-200 fallback, blocked fetches, subpath base",
            "bug": ("check_security_txt only GETs {target}/.well-known/security.txt. It therefore (a) "
                    "misses valid legacy /security.txt files, (b) treats SPA/HTML 200 fallbacks as a "
                    "present-but-broken security.txt, (c) overclaims 'No security.txt' on 403/429/5xx/0 "
                    "fetches, and (d) builds the URL from the target path, so a subpath target "
                    "(e.g. /aegisops/) probes /aegisops/.well-known/security.txt instead of the origin root."),
            "patch": ("Build the URL from the origin (scheme://netloc) of the final URL; on 404/410 at "
                      "/.well-known/security.txt, fall back to /security.txt (RFC 9116 legacy location); "
                      "treat 200 + text/html (or HTML body) as absent; on 401/403/429/5xx/0 emit info "
                      "'security.txt check inconclusive' instead of a missing-file claim. Also parse "
                      "Expires with datetime.fromisoformat (offsets/fractional seconds), not only %Z formats."),
            "test": ("tests/test_v10_security_txt.py: fixtures for legacy-only valid file, HTML-200 fallback, "
                     "403 fetch, subpath target with origin-root file, and Expires with +00:00 offset; "
                     "assert no FP missing-file findings and correct inconclusive info.")})
    if "private" in fp_reasons or "no-store" in fp_reasons:
        fixes.append({
            "title": "Cache check ignores private/no-store and matches 'public' case-sensitively",
            "bug": ("check_cache_headers flags any Set-Cookie response whose Cache-Control contains the "
                    "substring 'public' or 'max-age' (value case preserved, so 'Public' is missed; "
                    "'private, max-age=…' and 'no-store' are still flagged; max-age=0 is flagged). "
                    "Shared caches must not store private/no-store responses, so the 'shared caches may "
                    "replay' claim is false there. Set-Cookie alone also does not prove an authenticated "
                    "response."),
            "patch": ("Parse Cache-Control into lowercased directives; flag only when (public or s-maxage>0 "
                      "or max-age>0) and private absent and no-store absent; retitle to 'Cookie-setting "
                      "response marked shared-cacheable' and name the cookies in evidence."),
            "test": ("tests/test_v10_cache.py: header fixtures private+max-age+Set-Cookie (no finding), "
                     "no-store+public+Set-Cookie (no finding), max-age=0+Set-Cookie (no finding), "
                     "'Public'+Set-Cookie (finding), public+Set-Cookie (finding).")})
    if "nonce/hash" in fp_reasons:
        fixes.append({
            "title": "CSP 'unsafe-inline' flagged even when a nonce/hash makes browsers ignore it",
            "bug": ("check_header_values flags 'unsafe-inline' in the effective script-src without checking "
                    "for nonce-*/sha256-*/sha384-*/sha512-*/'strict-dynamic' tokens. Under CSP2+, "
                    "'unsafe-inline' is ignored when a nonce or hash is present, so 'CSP allows "
                    "unsafe-inline scripts' is false for nonce-based policies (the recommended pattern)."),
            "patch": ("Skip the unsafe-inline finding when the effective script-src contains any "
                      "'nonce-…', 'sha256-…', 'sha384-…', 'sha512-…' or 'strict-dynamic' token; optionally "
                      "emit an info 'redundant unsafe-inline alongside nonce (ignored by modern browsers)'."),
            "test": ("tests/test_v10_csp.py: script-src 'self' 'nonce-abc' 'unsafe-inline' (no medium finding), "
                     "script-src 'unsafe-inline' alone (finding), hash + unsafe-inline (no finding).")})
    if "only the first cookie" in fn_text or "substring" in fn_text:
        fixes.append({
            "title": "Cookie check examines only the first cookie, by substring (recall bug observed)",
            "bug": ("_headers_dict joins all Set-Cookie lines with ', ' (lossy: Expires contains commas) and "
                    "check_cookies extracts only the first cookie name, then substring-searches the joined "
                    "string for 'secure'/'httponly'/'samesite'. Flags on later cookies mask missing flags "
                    "on the first, missing flags on later cookies are never reported, and substrings inside "
                    "values/paths can mask missing attributes. SameSite=None without Secure is also missed."),
            "patch": ("Preserve Set-Cookie as a list end-to-end (headers multi-dict); parse each cookie's "
                      "attributes (split on ';', key=value/flag) and emit per-cookie findings; add "
                      "SameSite=None-without-Secure as a medium finding."),
            "test": ("tests/test_v10_cookies.py: two cookies where the second lacks HttpOnly (finding names "
                     "the second), cookie value containing the substring 'secure' without the attribute "
                     "(finding), SameSite=None without Secure (finding).")})
    if "keeps only the last" in fn_text:
        fixes.append({
            "title": "Duplicate response headers collapsed last-wins (CSP/HSTS semantics lost)",
            "bug": ("_headers_dict overwrites repeated non-cookie headers, so with two CSP headers only the "
                    "last is analyzed (browsers enforce the intersection of all), and with two HSTS headers "
                    "only the last is analyzed (browsers process the first). Both directions produce FP/FN "
                    "verdicts on multi-header sites."),
            "patch": ("Carry headers as an ordered multi-dict (list of pairs) into check_security_headers/"
                      "check_header_values; evaluate CSP claims over the intersection of all CSP headers and "
                      "HSTS over the first HSTS header."),
            "test": ("tests/test_v10_multiheader.py: CSP A allows unsafe-inline + CSP B forbids it (no finding), "
                     "HSTS first max-age=31536000 + second max-age=60 (no short-max-age finding).")})
    if "redirect hop" in fp_reasons:
        fixes.append({
            "title": "HSTS on an HTTPS redirect hop not credited",
            "bug": ("Header probes evaluate only the final response. An HSTS header sent on an HTTPS "
                    "redirect hop for the same host is stored by browsers, so 'Missing HSTS' is false "
                    "when the chain carries it."),
            "patch": ("Record redirect-chain headers in http_get evidence and credit HSTS from any HTTPS "
                      "hop for the final host (other headers remain final-response only)."),
            "test": ("tests/test_v10_hsts_chain.py: loopback HTTPS redirector sending HSTS on the 301 and "
                     "none on the 200; passive run yields no Missing-HSTS finding.")})
    return fixes


def write_outputs(records, total_runtime):
    all_verdicts = [v for r in records for v in r["verdicts"]]
    all_fn = [n for r in records for n in r["fn_notes"]]
    tp = sum(1 for v in all_verdicts if v["verdict"] == "TP")
    fp = sum(1 for v in all_verdicts if v["verdict"] == "FP")
    measured_records = [r for r in records if r["site_status"] == "measured"]
    m_verdicts = [v for r in measured_records for v in r["verdicts"]]
    m_tp = sum(1 for v in m_verdicts if v["verdict"] == "TP")
    m_fp = sum(1 for v in m_verdicts if v["verdict"] == "FP")
    ni_verdicts = [v for v in all_verdicts if v["severity"] != "info"]
    ni_tp = sum(1 for v in ni_verdicts if v["verdict"] == "TP")
    ni_fp = sum(1 for v in ni_verdicts if v["verdict"] == "FP")

    results = {
        "generated": GENERATED, "definition": DEFINITION,
        "mode": "passive (AegisAgent passive=True, parallel=1, sequential, >=0.7s pause)",
        "sites_attempted": len(records),
        "sites_measured": len(measured_records),
        "total_findings": len(all_verdicts), "tp": tp, "fp": fp,
        "precision_pct": precision(tp, fp),
        "precision_measured_only_pct": precision(m_tp, m_fp),
        "precision_excluding_info_pct": precision(ni_tp, ni_fp),
        "total_runtime_s": round(total_runtime, 1),
        "sites": [{
            "site": r["raw"]["site"], "category": r["raw"]["category"],
            "url": r["raw"]["url"], "replacement_for": r.get("replacement_for"),
            "site_status": r["site_status"],
            "http_status": r["observation"]["main"]["status"],
            "final_url": r["observation"]["main"]["final_url"],
            "score": r["raw"]["score"], "runtime_s": r["raw"]["runtime_s"],
            "findings": [{"check": v["check"], "title": v["title"],
                          "severity": v["severity"], "verdict": v["verdict"]}
                         for v in r["verdicts"]],
            "tp": sum(1 for v in r["verdicts"] if v["verdict"] == "TP"),
            "fp": sum(1 for v in r["verdicts"] if v["verdict"] == "FP"),
            "fn_notes": r["fn_notes"],
        } for r in records],
    }
    (HERE / "real50-results.json").write_text(json.dumps(results, indent=2) + "\n")

    adjudication = {
        "generated": GENERATED, "definition": DEFINITION,
        "method": ("Fresh fetch per site (same User-Agent as the agent): raw headers with "
                   "duplicates preserved + redirect chain, per-cookie attribute parse, "
                   "origin-root /.well-known/security.txt + legacy /security.txt, TLS "
                   "handshakes via proxy CONNECT (the transport HTTPS uses) incl. version "
                   "matrix and certificate parse. Verdicts compare each finding's claim "
                   "against that raw evidence."),
        "summary": {"total_findings": len(all_verdicts), "tp": tp, "fp": fp,
                    "precision_pct": precision(tp, fp),
                    "measured_only": {"tp": m_tp, "fp": m_fp,
                                      "precision_pct": precision(m_tp, m_fp)},
                    "excluding_info": {"tp": ni_tp, "fp": ni_fp,
                                       "precision_pct": precision(ni_tp, ni_fp)}},
        "findings": all_verdicts,
        "observations": {r["raw"]["url"]: slim_observation(r["observation"])
                         for r in records},
    }
    (HERE / "real50-adjudication.json").write_text(
        json.dumps(adjudication, indent=2) + "\n")

    taxonomy = fp_taxonomy(all_verdicts)
    fixes = build_fixes(all_verdicts, all_fn)
    per_probe = {}
    for v in all_verdicts:
        row = per_probe.setdefault(v["check"], {"tp": 0, "fp": 0})
        row["tp" if v["verdict"] == "TP" else "fp"] += 1

    lines = [
        "# AegisOps v10 — 50 real sites, passive evaluation (track A)",
        "",
        f"Generated {GENERATED} by `run_real50.py`. PASSIVE ONLY: "
        "`AegisAgent(passive=True, parallel=1)`, sequential runs, ≥0.7s pause "
        "between sites. One GET for header/cookie/cache posture + "
        "`security.txt` + TLS handshakes. No active probing of third parties. "
        "Nothing published.",
        "",
        "## TP/FP definition",
        "",
        DEFINITION,
        "",
        "Adjudication re-fetches every site fresh (same User-Agent "
        "`AegisOps-Agent/1.0`, up to 4 attempts because this vantage's egress "
        "proxy times out transiently): raw headers with duplicates preserved and the "
        "redirect chain, every `Set-Cookie` value parsed per-cookie, "
        "`/.well-known/security.txt` plus legacy `/security.txt`, and TLS "
        "handshakes through the proxy CONNECT transport HTTPS actually uses "
        "(version matrix + certificate). Only when the fresh fetch still fails "
        "after retries while the agent's archived raw exchange captured a real "
        "response are header/cookie/cache verdicts taken from that archived "
        "snapshot, disclosed in each affected finding's reason. A site counts as *measured* when the "
        "fresh fetch returns a normal 2xx/3xx page response; bot-blocked "
        "(401/403/429/503 challenge) and unreachable sites are recorded "
        "honestly and replaced from a category-matched reserve list to reach "
        "50 measured sites.",
        "",
        "## Headline numbers",
        "",
        f"- Sites attempted: {len(records)}; measured: {len(measured_records)}; "
        f"blocked: {sum(1 for r in records if r['site_status'] == 'blocked')}; "
        f"unreachable: {sum(1 for r in records if r['site_status'] == 'unreachable')}; "
        f"HTTP error: {sum(1 for r in records if r['site_status'] == 'http_error')}",
        f"- Total findings adjudicated: {len(all_verdicts)} (TP {tp}, FP {fp})",
        f"- **Precision (all findings): {precision(tp, fp)}%**",
        f"- Precision, measured sites only: {precision(m_tp, m_fp)}% (TP {m_tp}, FP {m_fp})",
        f"- Precision, excluding info-severity findings: {precision(ni_tp, ni_fp)}% "
        f"(TP {ni_tp}, FP {ni_fp})",
        f"- Total wall-clock runtime: {round(total_runtime, 1)}s",
        "",
        "## Per-site results",
        "",
        "| Site | Category | Status | HTTP | Score | Findings | TP | FP | Runtime |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in records:
        raw = r["raw"]
        name = raw["site"] + (f" (replaces {r['replacement_for']})"
                              if r.get("replacement_for") else "")
        lines.append(
            f"| {name} | {raw['category']} | {r['site_status']} | "
            f"{r['observation']['main']['status']} | {raw['score']} | "
            f"{len(r['verdicts'])} | "
            f"{sum(1 for v in r['verdicts'] if v['verdict'] == 'TP')} | "
            f"{sum(1 for v in r['verdicts'] if v['verdict'] == 'FP')} | "
            f"{raw['runtime_s']}s |")
    # Anonymized per-category aggregate (no site names).
    cat_rows = {}
    for r in records:
        c = cat_rows.setdefault(r["raw"]["category"],
                                {"attempted": 0, "measured": 0, "tp": 0, "fp": 0})
        c["attempted"] += 1
        c["measured"] += 1 if r["site_status"] == "measured" else 0
        c["tp"] += sum(1 for v in r["verdicts"] if v["verdict"] == "TP")
        c["fp"] += sum(1 for v in r["verdicts"] if v["verdict"] == "FP")
    lines += ["", "## Per-category aggregate (anonymized)", "",
              "| Category | Attempted | Measured | Findings | TP | FP | Precision |",
              "|---|---:|---:|---:|---:|---:|---:|"]
    for cat in sorted(cat_rows):
        c = cat_rows[cat]
        lines.append(f"| {cat} | {c['attempted']} | {c['measured']} | "
                     f"{c['tp'] + c['fp']} | {c['tp']} | {c['fp']} | "
                     f"{precision(c['tp'], c['fp'])}% |")
    lines += ["", "## Precision by probe", "",
              "| Probe (check) | TP | FP | Precision |", "|---|---:|---:|---:|"]
    for check in sorted(per_probe):
        row = per_probe[check]
        lines.append(f"| {check} | {row['tp']} | {row['fp']} | "
                     f"{precision(row['tp'], row['fp'])}% |")
    lines += ["", "## FP taxonomy (by probe and cause)", ""]
    if taxonomy:
        lines += ["| Probe | FP count | Cause | Example sites |", "|---|---:|---|---|"]
        for (check, cause), vs in sorted(taxonomy.items(),
                                         key=lambda kv: -len(kv[1])):
            examples = ", ".join(sorted({v["site"] for v in vs})[:4])
            lines.append(f"| {check} | {len(vs)} | {cause} | {examples} |")
    else:
        lines.append("No false positives.")
    lines += ["", "## Missed issues observed during adjudication (FN notes)", "",
              "Precision does not capture recall. These issues were visible in the "
              "fresh raw evidence but produced no finding; they are listed for the "
              "core fix pass and are not counted in precision.", ""]
    fn_counter = Counter()
    for r in records:
        for note in r["fn_notes"]:
            fn_counter[note] += 1
    if fn_counter:
        for note, count in fn_counter.most_common():
            lines.append(f"- ({count} site(s)) {note}")
    else:
        lines.append("- None observed.")
    lines += ["", "## Blocked / unreachable / replaced sites (honest record)", ""]
    unmeasured = [r for r in records if r["site_status"] != "measured"]
    if unmeasured:
        for r in unmeasured:
            main = r["observation"]["main"]
            lines.append(f"- **{r['raw']['site']}** ({r['raw']['url']}): "
                         f"{r['site_status']}, fresh HTTP {main['status']}"
                         + (f", error: {main['error']}" if main["error"] else "")
                         + f"; agent HTTP {r['raw']['http_status']}. Its "
                         f"{len(r['verdicts'])} finding(s) are adjudicated above "
                         "(posture claims from a non-representative response are FP).")
    else:
        lines.append("- None; every attempted site was measured.")
    replacements = [r for r in records if r.get("replacement_for")]
    if replacements:
        lines.append("")
        for r in replacements:
            lines.append(f"- Replacement: **{r['raw']['site']}** ({r['raw']['url']}) "
                         f"measured in place of {r['replacement_for']}.")
    lines += ["", "## FP fixes for core", "",
              "Exact bugs evidenced by this run's FPs/FNs, with minimal patch "
              "suggestions and regression-test sketches. Core was not edited "
              "by this track; the parent applies fixes centrally.", ""]
    if fixes:
        for i, fix in enumerate(fixes, 1):
            lines += [f"### {i}. {fix['title']}", "",
                      f"- **Bug:** {fix['bug']}",
                      f"- **Patch:** {fix['patch']}",
                      f"- **Regression test:** {fix['test']}", ""]
    else:
        lines.append("No tool-bug FPs observed.")
    lines += [
        "## Policy refinements counted TP under the stated definition",
        "",
        "- Missing `X-Frame-Options` alongside a CSP `frame-ancestors` directive, and "
        "ineffective XFO values overridden by `frame-ancestors`, are counted TP here "
        "(header absent / weak value present). A core refinement could downgrade these "
        "to info when `frame-ancestors` is present, since clickjacking protection "
        "exists; the adjudication reasons flag each occurrence.",
        "- Cookie `HttpOnly`/`SameSite` findings on non-session cookies (analytics, "
        "consent) are TP factually; severity policy for non-auth cookies is a core "
        "judgment call, noted per finding.",
        "",
        "## Limitations",
        "",
        "- Passive posture only: header/cookie/cache/security.txt/TLS. Nothing here "
        "speaks to application-layer security of these sites.",
        "- Single vantage point (sandbox egress proxy, one User-Agent, one fetch per "
        "site plus adjudication fetch). CDN edge variance, geo-routing and A/B header "
        "sets can differ between the agent fetch and the adjudication fetch; verdicts "
        "follow the fresh adjudication evidence and cite it.",
        "- TLS version matrix is bounded by the local OpenSSL client policy; a refused "
        "TLS 1.0/1.1 handshake can reflect client-side restrictions as well as server "
        "refusal. Deprecated-TLS TPs require a successful handshake, so they are not "
        "inflated by this limit. Adjudication probes TLS 1.0/1.1 pinned handshakes "
        "only when the tool claimed deprecated TLS for that site; verified + TLS "
        "1.2/1.3 observations settle all other TLS verdicts, so deprecated-TLS "
        "recall (issues the tool missed) is not measured by this track.",
        "- Scores are the agent's posture scores on the agent's own fetch; blocked/"
        "unreachable rows keep the agent score for the record but are excluded from "
        "the measured-only precision.",
        "",
        "## Reproduce",
        "",
        "```bash",
        "cd ~/workspace/hackathons/agent-project/evaluation-v10/real50",
        "python3 run_real50.py            # fresh agent runs + adjudication",
        "python3 run_real50.py --reuse-raw  # re-adjudicate archived raw runs",
        "```",
        "",
        "Files: `raw/<site>.json` (agent run: findings with evidence, score, "
        "runtime, HTTP status/headers snapshot, exchanges), `real50-results.json` "
        "(per-site score/findings/TP/FP/runtime), `real50-adjudication.json` (every "
        "finding with verdict, reason and proof, plus per-site raw observations), "
        "`REAL50.md` (this file).",
        "",
    ]
    (HERE / "REAL50.md").write_text("\n".join(lines) + "\n")
    return results


def evaluate_one(name, category, url, replacement_for=None, reuse_raw=False):
    slug = slugify(name, url)
    raw_path = HERE / "raw" / f"{slug}.json"
    if reuse_raw and raw_path.exists():
        raw = json.loads(raw_path.read_text())
        print(f"[reuse-raw] {name} {url}", flush=True)
    else:
        raw = run_agent_site(name, category, url)
        raw_path.write_text(json.dumps(raw, indent=2, default=str) + "\n")
    obs = observe_site(raw)
    verdicts, fn_notes = adjudicate_site(raw, obs)
    tp = sum(1 for v in verdicts if v["verdict"] == "TP")
    fp = sum(1 for v in verdicts if v["verdict"] == "FP")
    print(f"[{obs['site_status']}] {name} score={raw['score']} findings={len(verdicts)} "
          f"TP={tp} FP={fp} runtime={raw['runtime_s']}s", flush=True)
    return {"raw": raw, "observation": obs, "verdicts": verdicts,
            "fn_notes": fn_notes, "site_status": obs["site_status"],
            "replacement_for": replacement_for}


CHECKPOINT = HERE / "real50-checkpoint.json"


def save_checkpoint(records):
    data = [{"raw_slug": slugify(r["raw"]["site"], r["raw"]["url"]),
             "observation": slim_observation(r["observation"]),
             "verdicts": r["verdicts"], "fn_notes": r["fn_notes"],
             "site_status": r["site_status"],
             "replacement_for": r.get("replacement_for"),
             "replaced_by": bool(r.get("replaced_by"))} for r in records]
    CHECKPOINT.write_text(json.dumps(data, indent=2, default=str) + "\n")


def load_checkpoint():
    if not CHECKPOINT.exists():
        return []
    records = []
    for entry in json.loads(CHECKPOINT.read_text()):
        raw = json.loads((HERE / "raw" / f"{entry['raw_slug']}.json").read_text())
        records.append({"raw": raw, "observation": entry["observation"],
                        "verdicts": entry["verdicts"], "fn_notes": entry["fn_notes"],
                        "site_status": entry["site_status"],
                        "replacement_for": entry.get("replacement_for"),
                        "replaced_by": entry.get("replaced_by", False)})
    return records


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    reuse_raw = "--reuse-raw" in argv
    limit = None
    if "--limit" in argv:
        limit = int(argv[argv.index("--limit") + 1])
    sites = SITES[:limit] if limit else SITES
    target_measured = min(50, len(sites)) if limit else 50
    records = [] if "--fresh" in argv else load_checkpoint()
    done_urls = {r["raw"]["url"] for r in records}
    if records:
        print(f"[resume] {len(records)} checkpointed site(s) loaded", flush=True)
    t_start = time.time()
    for i, (name, category, url) in enumerate(sites):
        if url in done_urls:
            continue
        records.append(evaluate_one(name, category, url, reuse_raw=reuse_raw))
        save_checkpoint(records)
        if i < len(sites) - 1:
            time.sleep(PAUSE_S)
    # Replacements to reach 50 measured sites.
    reserves = [r for r in RESERVES if r[2] not in done_urls]
    while sum(1 for r in records if r["site_status"] == "measured") < target_measured \
            and reserves:
        unmeasured = [r for r in records if r["site_status"] != "measured"
                      and not r.get("replaced_by")]
        if not unmeasured:
            break
        missing = unmeasured[0]
        missing["replaced_by"] = True
        idx = next((i for i, r in enumerate(reserves)
                    if r[1] == missing["raw"]["category"]), 0)
        name, category, url = reserves.pop(idx)
        time.sleep(PAUSE_S)
        records.append(evaluate_one(name, category, url,
                                    replacement_for=missing["raw"]["site"],
                                    reuse_raw=reuse_raw))
        save_checkpoint(records)
    total_runtime = time.time() - t_start
    results = write_outputs(records, total_runtime)
    print(f"\nDONE attempted={results['sites_attempted']} measured={results['sites_measured']} "
          f"findings={results['total_findings']} TP={results['tp']} FP={results['fp']} "
          f"precision={results['precision_pct']}% runtime={results['total_runtime_s']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
