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

SECURITY_HEADERS = {
    "Content-Security-Policy": ("high", "Missing CSP allows XSS impact amplification."),
    "Strict-Transport-Security": ("medium", "Missing HSTS allows protocol downgrade."),
    "X-Content-Type-Options": ("low", "Missing nosniff enables MIME sniffing."),
    "X-Frame-Options": ("medium", "Missing frame protection enables clickjacking."),
    "Referrer-Policy": ("low", "Missing referrer policy leaks URLs to third parties."),
    "Permissions-Policy": ("low", "Missing permissions policy leaves powerful features unrestricted."),
}

EXPOSED_PATHS = ["/.env", "/.git/config", "/.git/HEAD", "/wp-config.php.bak",
                 "/config.json.bak", "/.aws/credentials", "/backup.sql", "/phpinfo.php"]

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
                findings.append({"check": "dependencies", "severity": "high",
                                 "title": f"{n} {v} affected by {vuln.get('id','?')}",
                                 "target": f"{eco}:{n}@{v}",
                                 "evidence": (vuln.get("summary") or "")[:160],
                                 "why": "Known-vulnerable dependency in production.",
                                 "fix": "Upgrade to a fixed version; re-run AegisOps to verify."})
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
