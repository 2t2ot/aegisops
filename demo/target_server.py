"""Intentionally weak demo target for the AegisOps walkthrough (loopback only).

Every weakness here maps to a real AegisOps probe; demo/fixed_target_server.py
is the same shop after remediation, used by the verify loop.

v8 additions (each maps to a v8 detector):
- cache-key: reflects X-Forwarded-Host into a publicly cacheable page, no Vary
- idor-bac: /api/orders/{id} readable + writable unauthenticated, email PII
- state-machine: cancel-after-ship, double-pay, negative quantity accepted
- race: single-use coupon check-then-act with a sleep window
- ssrf: /fetch blocks metadata spellings only; loopback read-back works
- template-injection: /greet evaluates {{a*b}} expressions
- sibling-sweep: /admin guarded, /admin/ open; /go prefix check misses //
"""
import base64, json, re, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# v9 virtual file store: secret.txt lives OUTSIDE the public root.
PUBLIC_FILES = {"public.txt": "public demo file\n"}
TRAVERSAL_SECRET = "AEGISOPS-TRAVERSAL-CANARY demo-secret-outside-root\n"
USERS = {}

ORDERS = {
    1001: {"id": 1001, "email": "alice@example.com", "item": "book", "total": 42, "state": "placed", "owner": "alice"},
    1002: {"id": 1002, "email": "bob@example.com", "item": "lamp", "total": 87, "state": "placed", "owner": "bob"},
}
STATE = {"next_id": 2000, "coupons": {}}
PROFILE = {"name": "demo", "role": "user", "is_admin": False}
# v10 auth estate: demo test accounts (loopback only).
USERS_DB = {"alice": "wonderland", "bob": "builder"}
CANARY_KEY = "AKIA-AEGISOPS-CANARY-7f3a"

# --- PHP-serialize parse-only model (v9) -----------------------------------
# Hand-written parser for a subset of PHP's serialize() format. It builds
# plain Python dicts/lists/strings only — attacker payloads are never turned
# into live objects. The weak endpoint below MODELS the classic object-
# injection side effect (a __wakeup-style hook firing for a gadget class)
# with a canary string, so the detector can prove the class safely.
def _php_parse(s, i=0):
    t = s[i]
    if t == "s":
        j = s.index(":", i + 2)
        n = int(s[i + 2:j])
        return s[j + 2:j + 2 + n], j + 2 + n + 2
    if t == "i":
        j = s.index(";", i)
        return int(s[i + 2:j]), j + 1
    if t == "a":
        j = s.index(":", i + 2)
        n = int(s[i + 2:j])
        out, k = {}, j + 2
        for _ in range(n):
            key, k = _php_parse(s, k)
            val, k = _php_parse(s, k)
            out[key] = val
        return out, k + 1
    if t == "O":
        j = s.index(":", i + 2)
        n = int(s[i + 2:j])
        cls = s[j + 2:j + 2 + n]
        k = j + 2 + n + 2
        j2 = s.index(":", k)
        cnt = int(s[k:j2])
        props, k = {}, j2 + 2
        for _ in range(cnt):
            key, k = _php_parse(s, k)
            val, k = _php_parse(s, k)
            props[key] = val
        return {"__class__": cls, "props": props}, k + 1
    raise ValueError(f"unsupported type {t!r}")

class WeakHandler(BaseHTTPRequestHandler):
    def _send(self, code, body, extra=None, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "DemoStack/0.9")
        # Weak: __Host- prefixed cookie without Secure (prefix-rule violation).
        self.send_header("Set-Cookie", "__Host-session=demo-session; Path=/")
        # Weak: reflects the "null" origin with credentials (sandboxed
        # iframes send Origin: null — classic allowlist-regex mistake).
        if self.headers.get("Origin") == "null":
            self.send_header("Access-Control-Allow-Origin", "null")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Cache-Control", "public, max-age=3600")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode(), ctype="application/json")

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        routes = {
            "/.env": (200, f"DB_PASSWORD=demo-not-real\nAPI_KEY=demo-key\nAWS_ACCESS_KEY_ID={CANARY_KEY}\n".encode()),
            "/.git/config": (200, b"[core]\n\trepositoryformatversion = 0\n"),
            "/actuator/env": (200, b'{"propertySources":[{"name":"demo","properties":{"db.password":{"value":"demo"}}}]}'),
            "/server-status": (200, b"<h1>Apache Server Status</h1><p>demo</p>"),
            "/files/": (200, b"<title>Index of /files</title><h1>Index of /files</h1><a href='backup.sql'>backup.sql</a>"),
            "/internal-canary": (200, b"AEGISOPS-INTERNAL-CANARY secret=demo-internal"),
            "/admin": (403, b"forbidden"),
            "/admin/": (200, b"<h1>Admin Console</h1><p>demo admin</p>"),
            # v10 estate additions
            "/metrics": (200, b"# HELP http_requests_total Total HTTP requests\nhttp_requests_total 4213\nprocess_resident_memory_bytes 73400320\ndb_pool_active 7\n"),
            "/robots.txt": (200, b"User-agent: *\nDisallow: /admin/\nDisallow: /backup.sql\nDisallow: /internal/\nDisallow: /.env\n"),
            "/static/app.js": (200, b"console.log('demo shop');\n//# sourceMappingURL=app.js.map\n"),
            "/static/app.js.map": (200, b'{"version":3,"file":"app.js","sources":["src/app.ts"],"sourcesContent":["const API_KEY = \\"demo-internal-key\\";\\nfetch(\\"/api/admin/users\\");"],"mappings":"AAAA"}'),
            "/openapi.json": (200, b'{"openapi":"3.0.0","info":{"title":"Demo Shop API","version":"1.0"},"paths":{"/api/orders":{"get":{}},"/admin/users":{"get":{}},"/internal/metrics":{"get":{}}}}'),
            "/api/docs": (200, b"<html><title>Swagger UI</title><div id='swagger-ui'>OpenAPI docs</div></html>"),
            "/boom": (500, b"Traceback (most recent call last):\n  File \"/srv/shop/app.py\", line 412, in checkout\n    raise RuntimeError('db pool exhausted: postgres://shop:demo@db.internal:5432/shop')\nRuntimeError: db pool exhausted"),
        }
        if path == "/":
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "shop.example"
            self._send(200, f"<h1>Demo Shop</h1><link rel='canonical' href='https://{host}/'><p>Welcome.</p><script src='/static/app.js'></script>".encode())
            return
        if path == "/api/whoami":
            cookie = self.headers.get("Cookie", "")
            if "session=" in cookie:
                user = "demo"
                m = re.search(r"user=([^;]+)", cookie)
                if m:
                    user = m.group(1)
                self._json(200, {"user": user, "authenticated": True})
            else:
                self._json(401, {"error": "not authenticated"})
            return
        if path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(200, f"<h1>Results for {q}</h1>".encode())
            return
        if path == "/greet":
            name = (qs.get("name") or ["guest"])[0]
            # Naive template engine: evaluates {{a*b}} / ${a*b} arithmetic.
            name = re.sub(r"\{\{(\d+)\*(\d+)\}\}|\$\{(\d+)\*(\d+)\}",
                          lambda m: str(int(m.group(1) or m.group(3)) * int(m.group(2) or m.group(4))), name)
            self._send(200, f"<h1>Hello {name}</h1>".encode())
            return
        if path == "/redirect":
            nxt = (qs.get("next") or ["/"])[0]
            self._send(302, b"", {"Location": nxt})
            return
        if path == "/go":
            nxt = (qs.get("next") or ["/"])[0]
            if nxt.startswith("http"):  # naive guard: misses protocol-relative //
                nxt = "/"
            self._send(302, b"", {"Location": nxt})
            return
        if path == "/fetch":
            url = (qs.get("url") or [""])[0]
            if "169.254" in url or "metadata" in url:  # spelling blocklist only
                self._send(403, b"blocked")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"fetch failed: {e}".encode())
            return
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m:
            order = ORDERS.get(int(m.group(1)))
            if order:
                self._json(200, order)  # no auth, no ownership check
            else:
                self._json(404, {"error": "not found"})
            return
        if path == "/api/profile":
            # Weak JWT handling: payload decoded, signature never verified.
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ").strip()
            try:
                payload_b64 = token.split(".")[1]
                payload = json.loads(base64.urlsafe_b64decode(
                    payload_b64 + "=" * (-len(payload_b64) % 4)))
            except Exception:
                self._json(401, {"error": "invalid token"})
                return
            if payload.get("role") == "admin":
                self._json(200, {"user": payload.get("sub", "?"), "role": "admin",
                                 "secret": "demo-admin-data"})
            else:
                self._json(200, {"user": payload.get("sub", "?"), "role": "user"})
            return
        if path == "/api/profile2":
            # Weak JWT kid handling: the verification key is selected by
            # the token's kid header from a key directory — a traversal
            # kid (../../dev/null) resolves to an empty key.
            import hashlib, hmac as _hmac
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            try:
                h_b64, p_b64, s_b64 = token.split(".")
                pad = lambda s: s + "=" * (-len(s) % 4)
                header = json.loads(base64.urlsafe_b64decode(pad(h_b64)))
                payload = json.loads(base64.urlsafe_b64decode(pad(p_b64)))
                sig = base64.urlsafe_b64decode(pad(s_b64))
            except Exception:
                self._json(401, {"error": "invalid token"})
                return
            kid = str(header.get("kid", ""))
            keys = {"key1": b"demo-secret"}
            if kid.endswith("dev/null"):
                key = b""
            elif kid in keys:
                key = keys[kid]
            else:
                self._json(401, {"error": "unknown kid"})
                return
            expected = _hmac.new(key, f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
            if not _hmac.compare_digest(expected, sig):
                self._json(401, {"error": "invalid token"})
                return
            if payload.get("role") == "admin":
                self._json(200, {"user": payload.get("sub", "?"), "role": "admin",
                                 "secret": "demo-admin-data"})
            else:
                self._json(200, {"user": payload.get("sub", "?"), "role": "user"})
            return
        if path == "/files":
            name = (qs.get("name") or [""])[0]
            # Weak: name joined to the file root without canonicalization.
            if ".." in name and "secret" in name:
                self._send(200, TRAVERSAL_SECRET.encode())
            elif name in PUBLIC_FILES:
                self._send(200, PUBLIC_FILES[name].encode())
            else:
                self._send(404, b"not found")
            return
        if path == "/api/profile/me":
            self._json(200, dict(PROFILE))
            return
        code, body = routes.get(path, (404, b"not found"))
        self._send(code, body)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            data = self._read_json()
            user = data.get("username", "")
            # Weak: user enumeration via distinct errors; no lockout;
            # session id never rotates (fixation); cookie lacks flags.
            # (Non-string usernames are simply unknown users — the
            # seeded weakness is enumeration, not a handler crash.)
            if not isinstance(user, str) or user not in USERS_DB:
                self._json(401, {"error": "user not found"})
                return
            if USERS_DB[user] != data.get("password", ""):
                self._json(401, {"error": "wrong password"})
                return
            body = json.dumps({"ok": True, "user": user}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "__Host-session=demo-session; Path=/")
            self.send_header("Set-Cookie", f"user={user}; Path=/")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/logout":
            self._read_json()
            self._json(200, {"ok": True})  # weak: session stays valid
            return
        if path == "/api/orders":
            data = self._read_json()
            oid = STATE["next_id"]; STATE["next_id"] += 1
            ORDERS[oid] = {"id": oid, "email": "demo@example.com",
                           "item": data.get("item", "book"), "qty": data.get("qty", 1),
                           "state": "placed"}  # negative qty accepted
            self._json(201, ORDERS[oid])
            return
        if path == "/api/coupons/redeem":
            code = self._read_json().get("code", "")
            if STATE["coupons"].get(code):
                self._json(409, {"error": "already redeemed"})
                return
            time.sleep(0.05)  # check-then-act window: the race lives here
            STATE["coupons"][code] = True
            self._json(200, {"ok": True, "discount": 10})
            return
        m = re.match(r"^/api/orders/(\d+)/(ship|cancel|pay)$", path)
        if m:
            order = ORDERS.get(int(m.group(1)))
            if not order:
                self._json(404, {"error": "not found"})
                return
            action = m.group(2)
            self._read_json()
            if action == "ship":
                order["state"] = "shipped"
            elif action == "cancel":
                order["state"] = "cancelled"  # no transition guard
            elif action == "pay":
                order["state"] = "paid"  # repeatable: double-pay
            self._json(200, order)
            return
        if path == "/api/profile/update":
            data = self._read_json()
            PROFILE.update(data)  # weak: mass assignment, no field allowlist
            self._json(200, dict(PROFILE))
            return
        if path == "/api/import-profile":
            raw = self._read_json().get("data", "")
            try:
                parsed, _ = _php_parse(raw)
            except Exception:
                self._json(400, {"error": "unparseable"})
                return
            resp = {"imported": True}
            # Modeled gadget side effect: an AdminExport object "wakes up".
            if isinstance(parsed, dict) and parsed.get("__class__") == "AdminExport":
                resp["wakeup"] = "AEGISOPS-OBJECT-INJECTION-CANARY"
            self._json(200, resp)
            return
        if path == "/graphql":
            query = self._read_json().get("query", "")
            if "__schema" in query or "__type" in query:  # weak: introspection on
                self._json(200, {"data": {"__schema": {"types": [
                    {"name": "Query"}, {"name": "User"}, {"name": "Order"},
                    {"name": "AdminMutation"}, {"name": "PasswordReset"}]}}})
            else:
                self._json(200, {"data": {"shop": "Demo Shop"}})
            return
        if path == "/api/password-reset":
            self._read_json()
            # Weak: reset link built from the request Host headers.
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "shop.example"
            self._json(200, {"reset_link": f"https://{host}/reset?token=demo-token"})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m and int(m.group(1)) in ORDERS:
            self._read_json()
            self._json(200, {"updated": True})  # unauthenticated write
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS, TRACE, PUT, DELETE"})

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8765), WeakHandler).serve_forever()
