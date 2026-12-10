"""Fixed demo target: the same shop after AegisOps remediation (loopback only).

Used by the verify loop: every finding the weak target triggers must be
resolved here, with no regressions.

v8 fixes: auth + ownership on orders, explicit state machine (409 on illegal
transitions, idempotent pay), atomic coupon redeem, SSRF guard that resolves
and refuses private/loopback (fail-closed), escaped template data, canonical
admin guard, relative-only redirects, host header ignored + private caching.
"""
import base64, hashlib, hmac, html, ipaddress, json, re, socket, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "private, no-store",
    "Vary": "Cookie, Origin",
}

ORDERS = {
    1001: {"id": 1001, "email": "alice@example.com", "item": "book", "total": 42, "state": "placed", "owner": "alice"},
    1002: {"id": 1002, "email": "bob@example.com", "item": "lamp", "total": 87, "state": "placed", "owner": "bob"},
}
STATE = {"next_id": 2000, "coupons": {}}
PROFILE = {"name": "demo", "role": "user", "is_admin": False}
PUBLIC_FILES = {"public.txt": "public demo file\n"}
JWT_SECRET = b"demo-fixed-secret"
CANONICAL_HOST = "shop.example"
LOCK = threading.Lock()
# v10 auth estate (fixed): rotating sessions, lockout, ownership.
USERS_DB = {"alice": "wonderland", "bob": "builder"}
SESSIONS = {}          # sid -> username
LOGIN_FAILURES = {}    # username -> (count, locked_until_epoch)
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 30

def _b64url_decode(seg):
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))

def _verify_jwt(token):
    """HS256 only: alg pinned, signature checked in constant time."""
    try:
        head_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(head_b64))
        if header.get("alg") != "HS256":
            return None
        expected = hmac.new(JWT_SECRET, f"{head_b64}.{payload_b64}".encode(),
                            hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64url_decode(sig_b64)):
            return None
        return json.loads(_b64url_decode(payload_b64))
    except Exception:
        return None
TRANSITIONS = {"ship": {"placed"}, "cancel": {"placed"}, "pay": {"placed", "shipped"}}

def _is_private_host(host):
    """Resolve and refuse non-public addresses; fail closed on any error."""
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return True
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    return False

class FixedHandler(BaseHTTPRequestHandler):
    def _send(self, code, body, extra=None, ctype="text/html"):
        extra = dict(extra or {})
        cookie = extra.pop("Set-Cookie",
                           "session=demo-session; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Set-Cookie", cookie)
        self.send_header("X-Request-Id", "req-fixed-demo")
        origin = self.headers.get("Origin", "")
        if origin == "https://shop.example":
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in extra.items():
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

    def _authed(self):
        return self.headers.get("X-Demo-Auth") == "demo-token"

    def _session_user(self):
        cookie = self.headers.get("Cookie", "")
        m = re.search(r"session=([^;]+)", cookie)
        if m:
            return SESSIONS.get(m.group(1))
        return None

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/":
            self._send(200, b"<h1>Demo Shop</h1><link rel='canonical' href='https://shop.example/'><p>Welcome.</p><script src='/static/app.js'></script>")
        elif path == "/api/whoami":
            user = self._session_user()
            if user:
                self._json(200, {"user": user, "authenticated": True})
            else:
                self._json(401, {"error": "not authenticated"})
        elif path == "/metrics":
            self._send(401, b"authentication required")
        elif path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /search\n")
        elif path == "/static/app.js":
            self._send(200, b"console.log('demo shop');\n")
        elif path == "/boom":
            self._send(500, b"Internal Server Error")
        elif path == "/search":
            q = html.escape((qs.get("q") or [""])[0])
            self._send(200, f"<h1>Results for {q}</h1>".encode())
        elif path == "/greet":
            name = html.escape((qs.get("name") or ["guest"])[0])
            self._send(200, f"<h1>Hello {name}</h1>".encode())
        elif path in ("/redirect", "/go"):
            nxt = (qs.get("next") or ["/"])[0]
            if not nxt.startswith("/") or nxt.startswith("//") or nxt.startswith("/\\"):
                nxt = "/"
            self._send(302, b"", {"Location": nxt})
        elif path == "/fetch":
            url = (qs.get("url") or [""])[0]
            host = urlparse(url).hostname or ""
            if not host or _is_private_host(host):
                self._send(403, b"blocked: non-public target")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"fetch failed: {e}".encode())
        elif path == "/api/profile":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            payload = _verify_jwt(token)
            if payload is None:
                self._json(401, {"error": "invalid token"})
                return
            role = payload.get("role", "user")
            resp = {"user": payload.get("sub", "?"), "role": role}
            if role == "admin":
                resp["secret"] = "demo-admin-data"
            self._json(200, resp)
        elif path == "/api/profile2":
            # Fixed: same fixed-key verification as /api/profile; the kid
            # header is ignored entirely (never selects key material).
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            payload = _verify_jwt(token)
            if payload is None:
                self._json(401, {"error": "invalid token"})
                return
            role = payload.get("role", "user")
            resp = {"user": payload.get("sub", "?"), "role": role}
            if role == "admin":
                resp["secret"] = "demo-admin-data"
            self._json(200, resp)
        elif path == "/api/profile/me":
            self._json(200, dict(PROFILE))
        elif path == "/files":
            name = (qs.get("name") or [""])[0]
            # Fixed: canonicalize to a basename and serve only the allowlist.
            base_name = name.replace("\\", "/").rsplit("/", 1)[-1]
            if base_name in PUBLIC_FILES and ".." not in name:
                self._send(200, PUBLIC_FILES[base_name].encode())
            else:
                self._send(404, b"not found")
        elif path == "/.well-known/security.txt":
            self._send(200, b"Contact: mailto:security@shop.example\n"
                            b"Expires: 2027-12-31T00:00:00.000Z\n"
                            b"Encryption: https://shop.example/pgp-key.txt\n"
                            b"Preferred-Languages: en\n"
                            b"Canonical: https://shop.example/.well-known/security.txt\n"
                            b"Policy: https://shop.example/security-policy\n")
        elif re.match(r"^/admin/?$", path, re.IGNORECASE) or path.lower().startswith("/admin"):
            self._send(401, b"authentication required")
        else:
            m = re.match(r"^/api/orders/(\d+)$", path)
            if m:
                user = self._session_user()
                if not self._authed() and not user:
                    self._json(401, {"error": "authentication required"})
                    return
                order = ORDERS.get(int(m.group(1)))
                if not order:
                    self._json(404, {"error": "not found"})
                    return
                # Fixed: per-object ownership for session users.
                if user and order.get("owner") != user:
                    self._json(403, {"error": "forbidden"})
                    return
                self._json(200, order)
            else:
                self._send(404, b"not found")

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/login":
            import secrets as _secrets
            import time as _time
            data = self._read_json()
            user = data.get("username", "")
            if not isinstance(user, str):
                # Fixed: operator-object credentials are invalid input,
                # never a crash (a dict username must not reset the
                # connection and cascade into unrelated probes).
                self._json(401, {"error": "invalid credentials"})
                return
            now = _time.time()
            count, locked_until = LOGIN_FAILURES.get(user, (0, 0))
            if now < locked_until:
                self._json(429, {"error": "too many attempts; try later"})
                return
            # Fixed: generic error (no user enumeration), lockout, rotation.
            if USERS_DB.get(user) != data.get("password", ""):
                count += 1
                if count >= LOCKOUT_THRESHOLD:
                    LOGIN_FAILURES[user] = (count, now + LOCKOUT_SECONDS)
                    self._json(429, {"error": "too many attempts; try later"})
                else:
                    LOGIN_FAILURES[user] = (count, 0)
                    self._json(401, {"error": "invalid credentials"})
                return
            LOGIN_FAILURES.pop(user, None)
            sid = _secrets.token_hex(16)
            SESSIONS[sid] = user
            body = json.dumps({"ok": True, "user": user}).encode()
            self._send(200, body, {"Set-Cookie": f"session={sid}; Path=/; Secure; HttpOnly; SameSite=Lax"},
                       ctype="application/json")
            return
        if path == "/logout":
            self._read_json()
            cookie = self.headers.get("Cookie", "")
            m = re.search(r"session=([^;]+)", cookie)
            if m:
                SESSIONS.pop(m.group(1), None)  # fixed: server-side invalidation
            self._json(200, {"ok": True})
            return
        if path == "/api/orders":
            data = self._read_json()
            qty = data.get("qty", 1)
            if not isinstance(qty, int) or qty <= 0:
                self._json(400, {"error": "qty must be a positive integer"})
                return
            with LOCK:
                oid = STATE["next_id"]; STATE["next_id"] += 1
                ORDERS[oid] = {"id": oid, "email": "demo@example.com",
                               "item": data.get("item", "book"), "qty": qty, "state": "placed"}
            self._json(201, ORDERS[oid])
            return
        if path == "/api/coupons/redeem":
            code = self._read_json().get("code", "")
            with LOCK:  # atomic check-and-set: exactly one winner
                if STATE["coupons"].get(code):
                    self._json(409, {"error": "already redeemed"})
                    return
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
            with LOCK:
                if order["state"] not in TRANSITIONS[action]:
                    self._json(409, {"error": f"cannot {action} from state {order['state']}"})
                    return
                order["state"] = {"ship": "shipped", "cancel": "cancelled", "pay": "paid"}[action]
            self._json(200, order)
            return
        if path == "/api/profile/update":
            data = self._read_json()
            for field in ("name",):  # fixed: strict field allowlist
                if field in data:
                    PROFILE[field] = data[field]
            self._json(200, dict(PROFILE))
            return
        if path == "/api/import-profile":
            raw = self._read_json().get("data", "")
            if raw.lstrip().startswith("O:"):  # fixed: object payloads refused
                self._json(400, {"error": "object payloads not accepted; send JSON"})
                return
            self._json(200, {"imported": True})
            return
        if path == "/graphql":
            query = self._read_json().get("query", "")
            if "__schema" in query or "__type" in query:  # fixed: introspection off
                self._json(400, {"errors": [{"message": "introspection disabled"}]})
            else:
                self._json(200, {"data": {"shop": "Demo Shop"}})
            return
        if path == "/api/password-reset":
            self._read_json()
            # Fixed: reset links always use the configured canonical host.
            self._json(200, {"reset_link": f"https://{CANONICAL_HOST}/reset?token=demo-token"})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        if re.match(r"^/api/orders/(\d+)$", path):
            if not self._authed():
                self._json(401, {"error": "authentication required"})
                return
            self._read_json()
            self._json(200, {"updated": True})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS"})

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8766), FixedHandler).serve_forever()
