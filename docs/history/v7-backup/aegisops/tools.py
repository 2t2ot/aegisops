"""AegisOps agent tools: perception + action primitives (stdlib only)."""
import json, re, socket, ssl, urllib.request, urllib.error
from datetime import datetime, timezone

def http_get(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": "AegisOps-Agent/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(65536).decode("utf-8", "replace")
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""
    except Exception as e:
        return 0, {}, f"error: {e}"

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def http_request(url, method="GET", headers=None, timeout=8, follow_redirects=True):
    """General request helper. Returns (status, headers dict, body)."""
    hdrs = {"User-Agent": "AegisOps-Agent/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method=method)
    opener = urllib.request.build_opener() if follow_redirects else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(65536).decode("utf-8", "replace")
            return r.status, dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), ""
    except Exception as e:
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

def check_tls(host, port=443):
    findings = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                version = ss.version()
                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                if days < 21:
                    findings.append({"check": "tls", "severity": "high",
                                     "title": f"TLS certificate expires in {days} days",
                                     "target": host, "evidence": cert["notAfter"],
                                     "why": "Expired certificates break trust and availability.",
                                     "fix": "Renew now and automate renewal (ACME)."})
                if version in ("TLSv1", "TLSv1.1"):
                    findings.append({"check": "tls", "severity": "medium",
                                     "title": f"Deprecated TLS version negotiated: {version}",
                                     "target": host, "evidence": version,
                                     "why": "Old TLS versions have known weaknesses.",
                                     "fix": "Disable TLS < 1.2 at the terminator."})
    except Exception as e:
        findings.append({"check": "tls", "severity": "info",
                         "title": "TLS check inconclusive", "target": host,
                         "evidence": str(e)[:120], "why": "Could not complete handshake.",
                         "fix": "Verify manually."})
    return findings

def check_dependencies_osv(packages):
    """packages: list of (name, version, ecosystem). Uses free OSV API (no key)."""
    findings = []
    if not packages:
        return findings
    queries = [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v, eco in packages]
    try:
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": queries}).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "AegisOps-Agent/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode())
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

def check_security_txt(base):
    base = base.rstrip("/")
    status, _, _ = http_get(base + "/.well-known/security.txt", timeout=5)
    if status != 200:
        return [{"check": "security-txt", "severity": "low",
                 "title": "No security.txt disclosure contact", "target": base,
                 "evidence": f"GET /.well-known/security.txt -> HTTP {status}",
                 "why": "Researchers cannot reach you; findings go unreported or public.",
                 "fix": "Publish /.well-known/security.txt with a monitored contact (RFC 9116)."}]
    return []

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
