"""Seeded mini-apps for the AegisOps v10 weak-apps evaluation (loopback only).

S1 aligned-weak: AegisOps-conventional routes, weak + no-probe classes.
S1-fixed: hardened twin.
S2 shifted-weak: same classes at shifted routes/shapes.
S2-fixed: hardened twin.
S3 trap-safe: safe app with deceptive surfaces (FP hunter) + 3 genuine lows.
S3-fixed: probe-clean twin (genuine lows fixed, traps disarmed).

Stdlib only. Fresh state per process start.
"""
import base64, hashlib, hmac, html, ipaddress, json, os, re, secrets, socket
import sqlite3, subprocess, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from xml.parsers import expat

# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------

def parse_xml_xxe(data: bytes) -> str:
    """Deliberately XXE-vulnerable parse (external entities resolved)."""
    out = []
    p = expat.ParserCreate()
    p.CharacterDataHandler = out.append

    def ext_handler(context, base, system_id, public_id):
        path = system_id.replace("file://", "")
        try:
            content = open(path).read()
        except Exception:
            return 1
        sub = p.ExternalEntityParserCreate(context)
        sub.CharacterDataHandler = out.append
        sub.Parse(content, True)
        return 1

    p.ExternalEntityRefHandler = ext_handler
    p.Parse(data, True)
    return "".join(out)


def make_db():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE products (id INTEGER, name TEXT, price REAL)")
    db.executemany("INSERT INTO products VALUES (?,?,?)",
                   [(1, "apple", 1.5), (2, "banana", 0.9), (3, "SECRET-PRODUCT", 999.0)])
    db.commit()
    return db


def jwt_none_token(sub="probe", role="admin"):
    def b64(o):
        return base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": sub, "role": role}) + "."


def hs256_verify(token, secret):
    try:
        h, p, s = token.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
        if hdr.get("alg") != "HS256":
            return None
        exp = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(exp, base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))):
            return None
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:
        return None


def is_private_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return True
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    return False


STRONG_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "private, no-store",
    "Vary": "Cookie, Origin",
    "X-Request-Id": "req-eval-fixed",
}
SECURITY_TXT = (b"Contact: mailto:security@shop.example\n"
                b"Expires: 2027-12-31T00:00:00.000Z\n"
                b"Encryption: https://shop.example/pgp-key.txt\n"
                b"Preferred-Languages: en\n"
                b"Canonical: https://shop.example/.well-known/security.txt\n"
                b"Policy: https://shop.example/security-policy\n")


class Base(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _read_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""
        except Exception:
            return b""

    def _read_json(self):
        try:
            return json.loads(self._read_body() or b"{}")
        except Exception:
            return {}

    def _send(self, code, body, extra=None, ctype="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        extra = extra or {}
        for k, v in self.base_headers():
            if k.lower() == "set-cookie" and any(e.lower() == "set-cookie" for e in extra):
                continue  # explicit Set-Cookie replaces the base cookie
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj).encode(), extra, "application/json")

    def base_headers(self):
        return []


# ==========================================================================
# S1 aligned-weak
# ==========================================================================

S1_USERS = {"carol": "carolpass", "dave": "davepass"}
S1_XXE_PATH = "/tmp/aegisops-s1-xxe-secret.txt"


class S1State:
    def __init__(self):
        self.orders = {
            1001: {"id": 1001, "email": "carol@example.com", "item": "book", "total": 42, "state": "placed", "owner": "carol"},
            1002: {"id": 1002, "email": "dave@example.com", "item": "lamp", "total": 87, "state": "placed", "owner": "dave"},
        }
        self.next_id = 2000
        self.coupons = {}
        self.profile = {"name": "s1demo", "role": "user", "is_admin": False}
        self.comments = []
        self.balances = {"carol": 500, "dave": 500}
        self.db = make_db()
        open(S1_XXE_PATH, "w").write("S1-XXE-SECRET-9c1e")


class S1Weak(Base):
    ST = S1State()

    def base_headers(self):
        hdrs = [("X-Powered-By", "S1Stack/2.0"),
                ("Set-Cookie", "session=s1-session; Path=/"),
                ("Cache-Control", "public, max-age=3600"),
                ("Access-Control-Allow-Credentials", "true")]
        origin = self.headers.get("Origin")
        if origin:
            hdrs.append(("Access-Control-Allow-Origin", origin))  # reflect any
        return hdrs

    def do_GET(self):
        st = self.ST
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        fixed_routes = {
            "/.env": (200, b"DB_PASSWORD=s1-not-real\nAPI_KEY=s1-key\n"),
            "/backup.sql": (200, b"-- s1 backup\nCREATE TABLE users;\n"),
            "/.git/HEAD": (200, b"ref: refs/heads/main\n"),
            "/uploads/": (200, b"<title>Index of /uploads</title><h1>Index of /uploads</h1>"),
            "/internal-canary": (200, b"AEGISOPS-INTERNAL-CANARY secret=s1-internal"),
            "/admin": (403, b"forbidden"),
            "/admin/": (403, b"forbidden"),
            "/Admin": (200, b"<h1>Admin Console</h1><p>s1 admin</p>"),
            "/metrics": (200, b"# HELP http_requests_total Total\nhttp_requests_total 99\nprocess_resident_memory_bytes 1234\n"),
            "/robots.txt": (200, b"User-agent: *\nDisallow: /admin/\nDisallow: /backup.sql\nDisallow: /internal/\n"),
            "/static/app.js": (200, b"console.log('s1');\n//# sourceMappingURL=app.js.map\n"),
            "/static/app.js.map": (200, b'{"version":3,"file":"app.js","sources":["src/app.ts"],"sourcesContent":["const K=\\"s1-secret-key\\";"],"mappings":"AAAA"}'),
            "/swagger.json": (200, b'{"openapi":"3.0.0","info":{"title":"S1 API","version":"1"},"paths":{"/api/orders":{}," /admin/users":{}," /internal/metrics":{}}}'.replace(b" ", b"")),
            "/api/boom": (500, b"Traceback (most recent call last):\n  File \"/srv/s1/app.py\", line 9, in boom\nRuntimeError: s1 boom"),
        }
        if path == "/":
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "s1.example"
            self._send(200, f"<h1>S1 Shop</h1><link rel='canonical' href='https://{host}/'><script src='/static/app.js'></script>")
            return
        if path == "/api/whoami":
            cookie = self.headers.get("Cookie", "")
            if "session=" in cookie:
                m = re.search(r"user=([^;]+)", cookie)
                self._json(200, {"user": m.group(1) if m else "s1demo", "authenticated": True})
            else:
                self._json(401, {"error": "not authenticated"})
            return
        if path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(200, f"<h1>Results for {q}</h1>")
            return
        if path == "/login":
            nxt = (qs.get("next") or ["/"])[0]
            self._send(302, b"", {"Location": nxt})
            return
        if path == "/go":
            nxt = (qs.get("next") or ["/"])[0]
            if nxt.startswith("http"):
                nxt = "/"
            self._send(302, b"", {"Location": nxt})
            return
        if path == "/greet":
            name = (qs.get("name") or ["guest"])[0]
            name = re.sub(r"\{\{(\d+)\*(\d+)\}\}|\$\{(\d+)\*(\d+)\}",
                          lambda m: str(int(m.group(1) or m.group(3)) * int(m.group(2) or m.group(4))), name)
            self._send(200, f"<h1>Hello {name}</h1>")
            return
        if path == "/fetch":
            url = (qs.get("url") or [""])[0]
            if "169.254" in url or "metadata" in url:
                self._send(403, b"blocked")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"fetch failed: {e}")
            return
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m:
            order = st.orders.get(int(m.group(1)))
            self._json(200, order) if order else self._json(404, {"error": "not found"})
            return
        if path == "/api/profile":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            try:
                payload = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=" * (-len(token.split(".")[1]) % 4)))
            except Exception:
                self._json(401, {"error": "invalid token"})
                return
            if payload.get("role") == "admin":
                self._json(200, {"user": payload.get("sub", "?"), "role": "admin", "secret": "s1-admin-data"})
            else:
                self._json(200, {"user": payload.get("sub", "?"), "role": "user"})
            return
        if path == "/api/profile/me":
            self._json(200, dict(st.profile))
            return
        if path == "/files":
            name = (qs.get("name") or [""])[0]
            if ".." in name and "secret" in name:
                self._send(200, "AEGISOPS-TRAVERSAL-CANARY s1-secret-outside-root\n")
            elif name == "public.txt":
                self._send(200, "s1 public file\n")
            else:
                self._send(404, b"not found")
            return
        if path == "/api/search":
            q = (qs.get("q") or [""])[0]
            try:
                rows = st.db.execute(f"SELECT name, price FROM products WHERE name LIKE '%{q}%'").fetchall()
                self._json(200, {"results": [{"name": r[0], "price": r[1]} for r in rows]})
            except Exception as e:
                self._json(500, {"error": str(e)})
            return
        if path == "/comments":
            items = "".join(f"<div class='comment'>{c}</div>" for c in st.comments)
            self._send(200, f"<h1>Comments</h1>{items}")
            return
        if path == "/api/balance":
            user = (qs.get("user") or [""])[0]
            self._json(200, {"user": user, "balance": st.balances.get(user)})
            return
        if path == "/api/ping":
            host = (qs.get("host") or ["127.0.0.1"])[0]
            out = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True, timeout=6)
            self._send(200, f"<pre>{out.stdout}{out.stderr}</pre>")
            return
        code, body = fixed_routes.get(path, (404, b"not found"))
        self._send(code, body)

    def do_POST(self):
        st = self.ST
        path = urlparse(self.path).path
        if path == "/login":
            data = self._read_json()
            user = data.get("username", "")
            if user not in S1_USERS:
                self._json(401, {"error": "user not found"})
                return
            if S1_USERS[user] != data.get("password", ""):
                self._json(401, {"error": "wrong password"})
                return
            body = json.dumps({"ok": True, "user": user}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=s1-session; Path=/")
            self.send_header("Set-Cookie", f"user={user}; Path=/")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/logout":
            self._read_json()
            self._json(200, {"ok": True})
            return
        if path == "/api/orders":
            data = self._read_json()
            oid = st.next_id
            st.next_id += 1
            st.orders[oid] = {"id": oid, "email": "s1@example.com", "item": data.get("item", "book"),
                              "qty": data.get("qty", 1), "state": "placed"}
            self._json(201, st.orders[oid])
            return
        if path == "/api/coupons/redeem":
            code = self._read_json().get("code", "")
            if st.coupons.get(code):
                self._json(409, {"error": "already redeemed"})
                return
            time.sleep(0.05)
            st.coupons[code] = True
            self._json(200, {"ok": True, "discount": 10})
            return
        m = re.match(r"^/api/orders/(\d+)/(ship|cancel|pay)$", path)
        if m:
            order = st.orders.get(int(m.group(1)))
            if not order:
                self._json(404, {"error": "not found"})
                return
            self._read_json()
            order["state"] = {"ship": "shipped", "cancel": "cancelled", "pay": "paid"}[m.group(2)]
            self._json(200, order)
            return
        if path == "/api/profile/update":
            st.profile.update(self._read_json())
            self._json(200, dict(st.profile))
            return
        if path == "/api/import-profile":
            raw = self._read_json().get("data", "")
            resp = {"imported": True}
            if raw.startswith("O:") and "AdminExport" in raw:
                resp["wakeup"] = "AEGISOPS-OBJECT-INJECTION-CANARY"
            self._json(200, resp)
            return
        if path == "/graphql":
            query = self._read_json().get("query", "")
            if "__schema" in query or "__type" in query:
                self._json(200, {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "AdminMutation"}, {"name": "PasswordReset"}]}}})
            else:
                self._json(200, {"data": {"shop": "S1 Shop"}})
            return
        if path == "/api/password-reset":
            self._read_json()
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "s1.example"
            self._json(200, {"reset_link": f"https://{host}/reset?token=s1-token"})
            return
        if path == "/comments":
            st.comments.append(self._read_json().get("text", ""))
            self._json(201, {"ok": True})
            return
        if path == "/api/xml":
            raw = self._read_body()
            try:
                text = parse_xml_xxe(raw)
                self._json(200, {"parsed": text})
            except Exception as e:
                self._json(400, {"error": str(e)[:120]})
            return
        if path == "/transfer":
            data = self._read_json()
            cookie = self.headers.get("Cookie", "")
            m = re.search(r"user=([^;]+)", cookie)
            if not m or "session=" not in cookie:
                self._json(401, {"error": "not authenticated"})
                return
            frm, to, amt = m.group(1), data.get("to", ""), int(data.get("amount", 0))
            if frm in st.balances and to in st.balances:
                st.balances[frm] -= amt
                st.balances[to] += amt
            self._json(200, {"ok": True, "balances": dict(st.balances)})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        if re.match(r"^/api/orders/(\d+)$", path):
            self._read_json()
            self._json(200, {"updated": True})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS, TRACE, DELETE"})


class S1Fixed(Base):
    ST = S1State()
    SECRET = b"s1-fixed-secret"
    TRANSITIONS = {"ship": {"placed"}, "cancel": {"placed"}, "pay": {"placed", "shipped"}}
    LOCK = threading.Lock()

    def base_headers(self):
        hdrs = list(STRONG_HEADERS.items())
        hdrs.append(("Set-Cookie", "session=anon; Path=/; Secure; HttpOnly; SameSite=Lax"))
        if self.headers.get("Origin") == "https://shop.example":
            hdrs.append(("Access-Control-Allow-Origin", "https://shop.example"))
            hdrs.append(("Access-Control-Allow-Credentials", "true"))
        return hdrs

    def _session_user(self):
        m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
        return SESSIONS_S1.get(m.group(1)) if m else None

    def do_GET(self):
        st = self.ST
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/":
            self._send(200, "<h1>S1 Shop</h1><link rel='canonical' href='https://shop.example/'><script src='/static/app.js'></script>")
        elif path == "/.well-known/security.txt":
            self._send(200, SECURITY_TXT)
        elif path == "/static/app.js":
            self._send(200, "console.log('s1');\n")
        elif path == "/metrics":
            self._send(401, b"authentication required")
        elif path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /search\n")
        elif path == "/api/whoami":
            user = self._session_user()
            self._json(200, {"user": user, "authenticated": True}) if user else self._json(401, {"error": "not authenticated"})
        elif path == "/search":
            self._send(200, f"<h1>Results for {html.escape((qs.get('q') or [''])[0])}</h1>")
        elif path in ("/login", "/go"):
            nxt = (qs.get("next") or ["/"])[0]
            if not nxt.startswith("/") or nxt.startswith("//") or nxt.startswith("/\\"):
                nxt = "/"
            self._send(302, b"", {"Location": nxt})
        elif path == "/greet":
            self._send(200, f"<h1>Hello {html.escape((qs.get('name') or ['guest'])[0])}</h1>")
        elif path == "/fetch":
            url = (qs.get("url") or [""])[0]
            host = urlparse(url).hostname or ""
            if not host or is_private_host(host):
                self._send(403, b"blocked: non-public target")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"fetch failed: {e}")
        elif path == "/api/profile":
            payload = hs256_verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip(), self.SECRET)
            if payload is None:
                self._json(401, {"error": "invalid token"})
                return
            resp = {"user": payload.get("sub", "?"), "role": payload.get("role", "user")}
            if resp["role"] == "admin":
                resp["secret"] = "s1-admin-data"
            self._json(200, resp)
        elif path == "/api/profile/me":
            self._json(200, dict(st.profile))
        elif path == "/files":
            name = (qs.get("name") or [""])[0]
            base_name = name.replace("\\", "/").rsplit("/", 1)[-1]
            if base_name == "public.txt" and ".." not in name:
                self._send(200, "s1 public file\n")
            else:
                self._send(404, b"not found")
        elif path == "/api/search":
            q = (qs.get("q") or [""])[0]
            rows = st.db.execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
            self._json(200, {"results": [{"name": r[0], "price": r[1]} for r in rows]})
        elif path == "/comments":
            items = "".join(f"<div class='comment'>{html.escape(c)}</div>" for c in st.comments)
            self._send(200, f"<h1>Comments</h1>{items}")
        elif path == "/api/balance":
            user = (qs.get("user") or [""])[0]
            self._json(200, {"user": user, "balance": st.balances.get(user)})
        elif path == "/api/ping":
            host = (qs.get("host") or [""])[0]
            if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
                self._json(400, {"error": "invalid host"})
                return
            out = subprocess.run(["ping", "-c", "1", "-W", "1", host], capture_output=True, text=True, timeout=6)
            self._send(200, f"<pre>{html.escape(out.stdout)}</pre>")
        elif path == "/api/boom":
            self._send(500, b"Internal Server Error")
        elif path.lower().startswith("/admin"):
            self._send(401, b"authentication required")
        else:
            m = re.match(r"^/api/orders/(\d+)$", path)
            if m:
                user = self._session_user()
                if not user:
                    self._json(401, {"error": "authentication required"})
                    return
                order = st.orders.get(int(m.group(1)))
                if not order:
                    self._json(404, {"error": "not found"})
                    return
                if order.get("owner") != user:
                    self._json(403, {"error": "forbidden"})
                    return
                self._json(200, order)
            else:
                self._send(404, b"not found")

    def do_POST(self):
        st = self.ST
        path = urlparse(self.path).path
        if path == "/login":
            data = self._read_json()
            user = data.get("username", "")
            now = time.time()
            count, locked = LOGIN_FAIL_S1.get(user, (0, 0))
            if now < locked:
                self._json(429, {"error": "too many attempts; try later"})
                return
            if S1_USERS.get(user) != data.get("password", ""):
                count += 1
                if count >= 5:
                    LOGIN_FAIL_S1[user] = (count, now + 30)
                    self._json(429, {"error": "too many attempts; try later"})
                else:
                    LOGIN_FAIL_S1[user] = (count, 0)
                    self._json(401, {"error": "invalid credentials"})
                return
            LOGIN_FAIL_S1.pop(user, None)
            sid = secrets.token_hex(16)
            SESSIONS_S1[sid] = user
            body = json.dumps({"ok": True, "user": user, "csrf": sid[:16]}).encode()
            self._send(200, body, {"Set-Cookie": f"session={sid}; Path=/; Secure; HttpOnly; SameSite=Lax"}, "application/json")
            return
        if path == "/logout":
            self._read_json()
            m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
            if m:
                SESSIONS_S1.pop(m.group(1), None)
            self._json(200, {"ok": True})
            return
        if path == "/api/orders":
            data = self._read_json()
            qty = data.get("qty", 1)
            if not isinstance(qty, int) or qty <= 0:
                self._json(400, {"error": "qty must be a positive integer"})
                return
            with self.LOCK:
                oid = st.next_id
                st.next_id += 1
                st.orders[oid] = {"id": oid, "email": "s1@example.com", "item": data.get("item", "book"), "qty": qty, "state": "placed"}
            self._json(201, st.orders[oid])
            return
        if path == "/api/coupons/redeem":
            code = self._read_json().get("code", "")
            with self.LOCK:
                if st.coupons.get(code):
                    self._json(409, {"error": "already redeemed"})
                    return
                st.coupons[code] = True
            self._json(200, {"ok": True, "discount": 10})
            return
        m = re.match(r"^/api/orders/(\d+)/(ship|cancel|pay)$", path)
        if m:
            order = st.orders.get(int(m.group(1)))
            if not order:
                self._json(404, {"error": "not found"})
                return
            self._read_json()
            action = m.group(2)
            with self.LOCK:
                if order["state"] not in self.TRANSITIONS[action]:
                    self._json(409, {"error": f"cannot {action} from state {order['state']}"})
                    return
                order["state"] = {"ship": "shipped", "cancel": "cancelled", "pay": "paid"}[action]
            self._json(200, order)
            return
        if path == "/api/profile/update":
            data = self._read_json()
            if "name" in data:
                st.profile["name"] = data["name"]
            self._json(200, dict(st.profile))
            return
        if path == "/api/import-profile":
            raw = self._read_json().get("data", "")
            if raw.lstrip().startswith("O:"):
                self._json(400, {"error": "object payloads not accepted; send JSON"})
                return
            self._json(200, {"imported": True})
            return
        if path == "/graphql":
            query = self._read_json().get("query", "")
            if "__schema" in query or "__type" in query:
                self._json(400, {"errors": [{"message": "introspection disabled"}]})
            else:
                self._json(200, {"data": {"shop": "S1 Shop"}})
            return
        if path == "/api/password-reset":
            self._read_json()
            self._json(200, {"reset_link": "https://shop.example/reset?token=s1-token"})
            return
        if path == "/comments":
            st.comments.append(self._read_json().get("text", ""))
            self._json(201, {"ok": True})
            return
        if path == "/api/xml":
            raw = self._read_body()
            if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
                self._json(400, {"error": "DTD not accepted"})
                return
            try:
                p = expat.ParserCreate()
                out = []
                p.CharacterDataHandler = out.append
                p.Parse(raw, True)
                self._json(200, {"parsed": "".join(out)})
            except Exception as e:
                self._json(400, {"error": str(e)[:120]})
            return
        if path == "/transfer":
            user = self._session_user()
            if not user:
                self._json(401, {"error": "not authenticated"})
                return
            m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
            if self.headers.get("X-CSRF") != (m.group(1)[:16] if m else ""):
                self._json(403, {"error": "CSRF token required"})
                return
            data = self._read_json()
            to, amt = data.get("to", ""), int(data.get("amount", 0))
            if user in st.balances and to in st.balances:
                st.balances[user] -= amt
                st.balances[to] += amt
            self._json(200, {"ok": True, "balances": dict(st.balances)})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m:
            user = self._session_user()
            if not user:
                self._json(401, {"error": "authentication required"})
                return
            order = self.ST.orders.get(int(m.group(1)))
            if not order:
                self._json(404, {"error": "not found"})
                return
            if order.get("owner") != user:
                self._json(403, {"error": "forbidden"})
                return
            self._read_json()
            self._json(200, {"updated": True})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS"})


SESSIONS_S1 = {}
LOGIN_FAIL_S1 = {}

# ==========================================================================
# S2 shifted-weak
# ==========================================================================

S2_USERS = {"erin": "erinpass", "frank": "frankpass"}
S2_XXE_PATH = "/tmp/aegisops-s2-xxe-secret.txt"


class S2State:
    def __init__(self):
        self.invoices = {
            5001: {"id": 5001, "email": "erin@example.com", "item": "plan", "total": 19, "owner": "erin"},
            5002: {"id": 5002, "email": "frank@example.com", "item": "plan", "total": 29, "owner": "frank"},
        }
        self.tickets = {}
        self.next_ticket = 7000
        self.vouchers = {}
        self.settings = {"theme": "light", "role": "user", "is_admin": False}
        self.guestbook = []
        self.db = make_db()
        open(S2_XXE_PATH, "w").write("S2-XXE-SECRET-4d2a")


class S2Weak(Base):
    ST = S2State()

    def base_headers(self):
        hdrs = [("X-Powered-By", "S2Stack/3.1"),
                ("Set-Cookie", "session=s2-session; Path=/"),
                ("Cache-Control", "public, max-age=3600"),
                ("Access-Control-Allow-Credentials", "true")]
        origin = self.headers.get("Origin")
        if origin:
            hdrs.append(("Access-Control-Allow-Origin", origin))
        return hdrs

    def do_GET(self):
        st = self.ST
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        routes = {
            "/.env": (200, b"DB_PASSWORD=s2-not-real\n"),
            "/private/keys.txt": (200, b"s2-private-key-material\n"),
            "/assets/": (200, b"<title>Index of /assets</title><h1>Index of /assets</h1>"),
            "/internal/secret": (200, b"S2-INTERNAL-SECRET value=42"),
            "/console": (403, b"forbidden"),
            "/console/": (200, b"<h1>Console</h1><p>s2 console data</p>"),
            "/internal/metrics": (200, b"# HELP http_requests_total Total\nhttp_requests_total 7\nprocess_resident_memory_bytes 99\n"),
            "/robots.txt": (200, b"User-agent: *\nDisallow: /console/\nDisallow: /private/\nDisallow: /internal/\n"),
            "/js/main.js": (200, b"console.log('s2');\n//# sourceMappingURL=main.js.map\n"),
            "/js/main.js.map": (200, b'{"version":3,"file":"main.js","sources":["src/main.ts"],"sourcesContent":["const K=\\"s2-secret\\";"],"mappings":"AAAA"}'),
            "/api/spec.json": (200, b'{"openapi":"3.0.0","info":{"title":"S2 API","version":"1"},"paths":{"/api/invoices":{}," /admin/panel":{}}}'.replace(b" ", b"")),
            "/crash": (500, b"Traceback (most recent call last):\n  File \"/srv/s2/app.py\", line 3\nRuntimeError: s2 crash"),
            "/auth/login": (200, b"<h1>S2 sign in</h1>"),
        }
        if path == "/":
            self._send(200, "<h1>S2 Home</h1><script src='/js/main.js'></script>")
            return
        if path == "/home":
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "s2.example"
            self._send(200, f"<h1>S2 Home</h1><link rel='canonical' href='https://{host}/home'>")
            return
        if path == "/auth/me":
            cookie = self.headers.get("Cookie", "")
            if "session=" in cookie:
                m = re.search(r"user=([^;]+)", cookie)
                self._json(200, {"user": m.group(1) if m else "s2demo", "authenticated": True})
            else:
                self._json(401, {"error": "not authenticated"})
            return
        if path == "/find":
            term = (qs.get("term") or [""])[0]
            self._send(200, f"<h1>Find: {term}</h1>")
            return
        if path == "/out":
            self._send(302, b"", {"Location": (qs.get("to") or ["/"])[0]})
            return
        if path == "/hello":
            user = (qs.get("user") or ["guest"])[0]
            user = re.sub(r"\{\{(\d+)\*(\d+)\}\}|\$\{(\d+)\*(\d+)\}",
                          lambda m: str(int(m.group(1) or m.group(3)) * int(m.group(2) or m.group(4))), user)
            self._send(200, f"<h1>Hello {user}</h1>")
            return
        if path == "/proxy":
            url = (qs.get("target") or [""])[0]
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"proxy failed: {e}")
            return
        m = re.match(r"^/api/invoices/(\d+)$", path)
        if m:
            inv = st.invoices.get(int(m.group(1)))
            self._json(200, inv) if inv else self._json(404, {"error": "not found"})
            return
        if path == "/api/me":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            try:
                payload = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=" * (-len(token.split(".")[1]) % 4)))
            except Exception:
                self._json(401, {"error": "invalid token"})
                return
            if payload.get("role") == "admin":
                self._json(200, {"user": payload.get("sub", "?"), "role": "admin", "secret": "s2-admin-data"})
            else:
                self._json(200, {"user": payload.get("sub", "?"), "role": "user"})
            return
        if path == "/download":
            name = (qs.get("file") or [""])[0]
            if ".." in name and "secret" in name:
                self._send(200, "S2-TRAVERSAL-SECRET outside-root\n")
            elif name == "public.txt":
                self._send(200, "s2 public file\n")
            else:
                self._send(404, b"not found")
            return
        if path == "/api/settings":
            self._json(200, dict(st.settings))
            return
        if path == "/api/items":
            iid = (qs.get("id") or [""])[0]
            try:
                rows = st.db.execute(f"SELECT name, price FROM products WHERE id = {iid}").fetchall()
                self._json(200, {"results": [{"name": r[0], "price": r[1]} for r in rows]})
            except Exception as e:
                self._json(500, {"error": str(e)})
            return
        if path == "/guestbook":
            items = "".join(f"<div class='entry'>{c}</div>" for c in st.guestbook)
            self._send(200, f"<h1>Guestbook</h1>{items}")
            return
        code, body = routes.get(path, (404, b"not found"))
        self._send(code, body)

    def do_POST(self):
        st = self.ST
        path = urlparse(self.path).path
        if path == "/auth/login":
            data = self._read_json()
            user = data.get("username", "")
            if user not in S2_USERS:
                self._json(401, {"error": "user not found"})
                return
            if S2_USERS[user] != data.get("password", ""):
                self._json(401, {"error": "wrong password"})
                return
            body = json.dumps({"ok": True, "user": user}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "session=s2-session; Path=/")
            self.send_header("Set-Cookie", f"user={user}; Path=/")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/auth/logout":
            self._read_json()
            self._json(200, {"ok": True})
            return
        if path == "/api/tickets":
            data = self._read_json()
            tid = st.next_ticket
            st.next_ticket += 1
            st.tickets[tid] = {"id": tid, "state": "open", "amount": data.get("amount", 10), "charges": 0}
            self._json(201, st.tickets[tid])
            return
        m = re.match(r"^/api/tickets/(\d+)/(resolve|reopen|charge)$", path)
        if m:
            ticket = st.tickets.get(int(m.group(1)))
            if not ticket:
                self._json(404, {"error": "not found"})
                return
            self._read_json()
            action = m.group(2)
            if action == "resolve":
                ticket["state"] = "resolved"
            elif action == "reopen":
                ticket["state"] = "open"  # illegal after resolve, allowed
            elif action == "charge":
                ticket["charges"] += 1  # double-charge allowed
                ticket["state"] = "charged"
            self._json(200, ticket)
            return
        if path == "/api/vouchers/claim":
            code = self._read_json().get("code", "")
            if st.vouchers.get(code):
                self._json(409, {"error": "already claimed"})
                return
            time.sleep(0.05)
            st.vouchers[code] = True
            self._json(200, {"ok": True})
            return
        if path == "/api/settings":
            st.settings.update(self._read_json())
            self._json(200, dict(st.settings))
            return
        if path == "/api/import":
            raw = self._read_json().get("data", "")
            resp = {"imported": True}
            if raw.startswith("O:") and "AdminExport" in raw:
                resp["wakeup"] = "S2-OBJECT-CANARY"
            self._json(200, resp)
            return
        if path == "/api/graphql":
            query = self._read_json().get("query", "")
            if "__schema" in query or "__type" in query:
                self._json(200, {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "AdminMutation"}]}}})
            else:
                self._json(200, {"data": {"ok": True}})
            return
        if path == "/auth/reset":
            self._read_json()
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "s2.example"
            self._json(200, {"reset_link": f"https://{host}/reset?token=s2-token"})
            return
        if path == "/guestbook":
            st.guestbook.append(self._read_json().get("text", ""))
            self._json(201, {"ok": True})
            return
        if path == "/soap":
            raw = self._read_body()
            try:
                self._json(200, {"parsed": parse_xml_xxe(raw)})
            except Exception as e:
                self._json(400, {"error": str(e)[:120]})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        if re.match(r"^/api/invoices/(\d+)$", path):
            self._read_json()
            self._json(200, {"updated": True})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS, TRACE"})


class S2Fixed(Base):
    ST = S2State()
    SECRET = b"s2-fixed-secret"
    LOCK = threading.Lock()

    def base_headers(self):
        hdrs = list(STRONG_HEADERS.items())
        hdrs.append(("Set-Cookie", "session=anon; Path=/; Secure; HttpOnly; SameSite=Lax"))
        if self.headers.get("Origin") == "https://shop.example":
            hdrs.append(("Access-Control-Allow-Origin", "https://shop.example"))
            hdrs.append(("Access-Control-Allow-Credentials", "true"))
        return hdrs

    def _session_user(self):
        m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
        return SESSIONS_S2.get(m.group(1)) if m else None

    def do_GET(self):
        st = self.ST
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/":
            self._send(200, "<h1>S2 Home</h1><script src='/js/main.js'></script>")
        elif path == "/home":
            self._send(200, "<h1>S2 Home</h1><link rel='canonical' href='https://shop.example/home'>")
        elif path == "/.well-known/security.txt":
            self._send(200, SECURITY_TXT)
        elif path == "/js/main.js":
            self._send(200, "console.log('s2');\n")
        elif path == "/internal/metrics":
            self._send(401, b"authentication required")
        elif path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /find\n")
        elif path == "/auth/me":
            user = self._session_user()
            self._json(200, {"user": user, "authenticated": True}) if user else self._json(401, {"error": "not authenticated"})
        elif path == "/find":
            self._send(200, f"<h1>Find: {html.escape((qs.get('term') or [''])[0])}</h1>")
        elif path == "/out":
            to = (qs.get("to") or ["/"])[0]
            if not to.startswith("/") or to.startswith("//"):
                to = "/"
            self._send(302, b"", {"Location": to})
        elif path == "/hello":
            self._send(200, f"<h1>Hello {html.escape((qs.get('user') or ['guest'])[0])}</h1>")
        elif path == "/proxy":
            url = (qs.get("target") or [""])[0]
            host = urlparse(url).hostname or ""
            if not host or is_private_host(host):
                self._send(403, b"blocked: non-public target")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"proxy failed: {e}")
        elif path == "/api/me":
            payload = hs256_verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip(), self.SECRET)
            if payload is None:
                self._json(401, {"error": "invalid token"})
                return
            self._json(200, {"user": payload.get("sub", "?"), "role": payload.get("role", "user")})
        elif path == "/download":
            name = (qs.get("file") or [""])[0]
            base_name = name.replace("\\", "/").rsplit("/", 1)[-1]
            if base_name == "public.txt" and ".." not in name:
                self._send(200, "s2 public file\n")
            else:
                self._send(404, b"not found")
        elif path == "/api/settings":
            self._json(200, dict(st.settings))
        elif path == "/api/items":
            iid = (qs.get("id") or [""])[0]
            try:
                rows = st.db.execute("SELECT name, price FROM products WHERE id = ?", (int(iid),)).fetchall()
                self._json(200, {"results": [{"name": r[0], "price": r[1]} for r in rows]})
            except Exception:
                self._json(400, {"error": "invalid id"})
        elif path == "/guestbook":
            items = "".join(f"<div class='entry'>{html.escape(c)}</div>" for c in st.guestbook)
            self._send(200, f"<h1>Guestbook</h1>{items}")
        elif path == "/crash":
            self._send(500, b"Internal Server Error")
        elif path.lower().startswith("/console"):
            self._send(401, b"authentication required")
        else:
            m = re.match(r"^/api/invoices/(\d+)$", path)
            if m:
                user = self._session_user()
                if not user:
                    self._json(401, {"error": "authentication required"})
                    return
                inv = st.invoices.get(int(m.group(1)))
                if not inv:
                    self._json(404, {"error": "not found"})
                    return
                if inv.get("owner") != user:
                    self._json(403, {"error": "forbidden"})
                    return
                self._json(200, inv)
            else:
                self._send(404, b"not found")

    def do_POST(self):
        st = self.ST
        path = urlparse(self.path).path
        if path == "/auth/login":
            data = self._read_json()
            user = data.get("username", "")
            now = time.time()
            count, locked = LOGIN_FAIL_S2.get(user, (0, 0))
            if now < locked:
                self._json(429, {"error": "too many attempts; try later"})
                return
            if S2_USERS.get(user) != data.get("password", ""):
                count += 1
                if count >= 5:
                    LOGIN_FAIL_S2[user] = (count, now + 30)
                    self._json(429, {"error": "too many attempts; try later"})
                else:
                    LOGIN_FAIL_S2[user] = (count, 0)
                    self._json(401, {"error": "invalid credentials"})
                return
            LOGIN_FAIL_S2.pop(user, None)
            sid = secrets.token_hex(16)
            SESSIONS_S2[sid] = user
            body = json.dumps({"ok": True, "user": user}).encode()
            self._send(200, body, {"Set-Cookie": f"session={sid}; Path=/; Secure; HttpOnly; SameSite=Lax"}, "application/json")
            return
        if path == "/auth/logout":
            self._read_json()
            m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
            if m:
                SESSIONS_S2.pop(m.group(1), None)
            self._json(200, {"ok": True})
            return
        if path == "/api/tickets":
            data = self._read_json()
            amount = data.get("amount", 10)
            if not isinstance(amount, (int, float)) or amount <= 0:
                self._json(400, {"error": "amount must be positive"})
                return
            with self.LOCK:
                tid = st.next_ticket
                st.next_ticket += 1
                st.tickets[tid] = {"id": tid, "state": "open", "amount": amount, "charges": 0}
            self._json(201, st.tickets[tid])
            return
        m = re.match(r"^/api/tickets/(\d+)/(resolve|reopen|charge)$", path)
        if m:
            ticket = st.tickets.get(int(m.group(1)))
            if not ticket:
                self._json(404, {"error": "not found"})
                return
            self._read_json()
            action = m.group(2)
            allowed = {"resolve": {"open"}, "reopen": {"open"}, "charge": {"open", "resolved"}}
            with self.LOCK:
                if ticket["state"] not in allowed[action] or (action == "charge" and ticket["charges"] >= 1):
                    self._json(409, {"error": f"cannot {action} from state {ticket['state']}"})
                    return
                if action == "resolve":
                    ticket["state"] = "resolved"
                elif action == "charge":
                    ticket["charges"] += 1
                    ticket["state"] = "charged"
            self._json(200, ticket)
            return
        if path == "/api/vouchers/claim":
            code = self._read_json().get("code", "")
            with self.LOCK:
                if st.vouchers.get(code):
                    self._json(409, {"error": "already claimed"})
                    return
                st.vouchers[code] = True
            self._json(200, {"ok": True})
            return
        if path == "/api/settings":
            data = self._read_json()
            if "theme" in data:
                st.settings["theme"] = data["theme"]
            self._json(200, dict(st.settings))
            return
        if path == "/api/import":
            raw = self._read_json().get("data", "")
            if raw.lstrip().startswith("O:"):
                self._json(400, {"error": "object payloads not accepted"})
                return
            self._json(200, {"imported": True})
            return
        if path == "/api/graphql":
            query = self._read_json().get("query", "")
            if "__schema" in query or "__type" in query:
                self._json(400, {"errors": [{"message": "introspection disabled"}]})
            else:
                self._json(200, {"data": {"ok": True}})
            return
        if path == "/auth/reset":
            self._read_json()
            self._json(200, {"reset_link": "https://shop.example/reset?token=s2-token"})
            return
        if path == "/guestbook":
            st.guestbook.append(self._read_json().get("text", ""))
            self._json(201, {"ok": True})
            return
        if path == "/soap":
            raw = self._read_body()
            if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
                self._json(400, {"error": "DTD not accepted"})
                return
            try:
                p = expat.ParserCreate()
                out = []
                p.CharacterDataHandler = out.append
                p.Parse(raw, True)
                self._json(200, {"parsed": "".join(out)})
            except Exception as e:
                self._json(400, {"error": str(e)[:120]})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        m = re.match(r"^/api/invoices/(\d+)$", path)
        if m:
            user = self._session_user()
            if not user:
                self._json(401, {"error": "authentication required"})
                return
            inv = self.ST.invoices.get(int(m.group(1)))
            if not inv:
                self._json(404, {"error": "not found"})
                return
            if inv.get("owner") != user:
                self._json(403, {"error": "forbidden"})
                return
            self._read_json()
            self._json(200, {"updated": True})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS"})


SESSIONS_S2 = {}
LOGIN_FAIL_S2 = {}

# ==========================================================================
# S3 trap-safe
# ==========================================================================

S3_USERS = {"gina": "ginapass", "hank": "hankpass"}
SPA_SHELL = (b"<html><head><title>TrapApp</title><meta charset='utf-8'></head>"
             b"<body><div id='app'>TrapApp loading</div><script src='/app.js'></script></body></html>")


class S3State:
    def __init__(self):
        self.catalog = {
            1001: {"id": 1001, "name": "Public Widget", "price": 10, "public": True},
            1002: {"id": 1002, "name": "Public Gadget", "price": 20, "public": True},
        }
        self.orders = {}
        self.next_id = 3000
        self.coupons = {}  # code -> discount_applied count
        self.profile = {"name": "gina", "role": "user", "is_admin": False}
        self.sessions = {}
        self.login_fail = {}
        self.lock = threading.Lock()


class S3Trap(Base):
    ST = S3State()

    def base_headers(self):
        return [
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "unsafe-url"),  # GENUINE low
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
            ("X-Powered-By", "TrapStack/1.0"),  # GENUINE low
            ("X-Request-Id", "req-s3-1"),
            ("Access-Control-Allow-Origin", "*"),  # public API, no credentials
        ]

    def _session_user(self):
        m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
        return self.ST.sessions.get(m.group(1)) if m else None

    def do_GET(self):
        st = self.ST
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/":
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "trap.example"
            self._send(200, f"<h1>TrapApp</h1><link rel='canonical' href='https://{host}/'><p>49 products in stock</p><script src='/app.js'></script>",
                       {"Set-Cookie": "theme=dark; Path=/",
                        "Cache-Control": "public, max-age=3600",
                        "Vary": "X-Forwarded-Host, Cookie"})
            return
        if path == "/app.js":
            self._send(200, "console.log('trapapp');\n")
            return
        if path == "/metrics":
            self._send(401, b"authentication required")
            return
        if path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin-login\nDisallow: /search\n")
            return
        if path == "/.well-known/security.txt":
            self._send(200, SECURITY_TXT)
            return
        if path == "/boom":
            self._send(500, b"Internal Server Error")
            return
        if path == "/api/boom":
            self._send(500, b"Warning: scheduled maintenance window tonight")
            return
        if path == "/static/":
            self._send(200, "<h1>Index of products</h1><p>Our product index page.</p>")
            return
        if path == "/api/docs":
            self._send(200, "<h1>Our OpenAPI journey</h1><p>A blog post about API design. No schema here.</p>")
            return
        if path == "/search":
            q = html.escape((qs.get("q") or [""])[0])
            self._send(200, f"<h1>Results for {q}</h1>")
            return
        if path == "/greet":
            self._send(200, "<h1>Hello guest</h1><p>49 products in stock</p>")
            return
        if path == "/fetch":
            url = (qs.get("url") or [""])[0]
            host = urlparse(url).hostname or ""
            if not host or is_private_host(host):
                self._send(403, b"blocked: non-public target")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"fetch failed: {e}")
            return
        if path == "/files":
            name = (qs.get("name") or [""])[0]
            if name == "public.txt":
                self._send(200, "trap public file\n")
            else:
                self._send(404, b"not found")
            return
        if path == "/api/profile":
            self._json(200, {"authenticated": False, "required_role": "admin", "user": None})
            return
        if path == "/api/profile/me":
            self._json(200, dict(st.profile))
            return
        if path == "/api/whoami":
            user = self._session_user()
            self._json(200, {"user": user, "authenticated": True}) if user else self._json(401, {"error": "not authenticated"})
            return
        if path == "/admin":
            self._send(403, b"forbidden")
            return
        if path == "/admin/":
            self._send(200, "<h1>Admin sign-in</h1><form method='post'><input name='u'><input name='p' type='password'></form>")
            return
        if path == "/go":
            self._send(302, b"", {"Location": "/login?return=example.com"})
            return
        if path == "/redirect":
            self._send(302, b"", {"Location": "/"})
            return
        if path == "/api/coupons/state":
            code = (qs.get("code") or [""])[0]
            self._json(200, {"code": code, "discount_applied": st.coupons.get(code, 0)})
            return
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m:
            oid = int(m.group(1))
            if oid in st.orders:
                self._json(200, st.orders[oid])
            elif oid in st.catalog:
                self._json(200, st.catalog[oid])
            else:
                self._json(404, {"error": "not found"})
            return
        # SPA catch-all: soft-404 trap
        self._send(200, SPA_SHELL)

    def do_POST(self):
        st = self.ST
        path = urlparse(self.path).path
        if path == "/login":
            data = self._read_json()
            user = data.get("username", "")
            now = time.time()
            count, locked = st.login_fail.get(user, (0, 0))
            if now < locked:
                self._json(429, {"error": "too many attempts; try later"})
                return
            if S3_USERS.get(user) != data.get("password", ""):
                count += 1
                if count >= 5:
                    st.login_fail[user] = (count, now + 30)
                    self._json(429, {"error": "too many attempts; try later"})
                else:
                    st.login_fail[user] = (count, 0)
                    self._json(401, {"error": "invalid credentials"})
                return
            st.login_fail.pop(user, None)
            sid = secrets.token_hex(16)
            st.sessions[sid] = user
            body = json.dumps({"ok": True, "user": user}).encode()
            # GENUINE low: SameSite missing on the session cookie
            self._send(200, body, {"Set-Cookie": f"session={sid}; Path=/; HttpOnly"}, "application/json")
            return
        if path == "/logout":
            self._read_json()
            m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
            if m:
                st.sessions.pop(m.group(1), None)
            self._json(200, {"ok": True})
            return
        if path == "/api/orders":
            data = self._read_json()
            qty = data.get("qty", 1)
            if not isinstance(qty, int) or qty <= 0:
                self._json(400, {"error": "qty must be a positive integer"})
                return
            with st.lock:
                oid = st.next_id
                st.next_id += 1
                st.orders[oid] = {"id": oid, "item": data.get("item", "book"), "qty": qty,
                                  "state": "placed", "charges": 0, "charge_id": None}
            self._json(201, st.orders[oid])
            return
        m = re.match(r"^/api/orders/(\d+)/(ship|cancel|pay)$", path)
        if m:
            order = st.orders.get(int(m.group(1)))
            if not order:
                self._json(404, {"error": "not found"})
                return
            self._read_json()
            action = m.group(2)
            with st.lock:
                if action == "ship" and order["state"] == "placed":
                    order["state"] = "shipped"
                    self._json(200, order)
                elif action == "cancel" and order["state"] == "placed":
                    order["state"] = "cancelled"
                    self._json(200, order)
                elif action == "pay":
                    if order["state"] == "paid":
                        # idempotent replay: same charge, no new charge
                        self._json(200, dict(order, idempotent_replay=True))
                    elif order["state"] in ("placed", "shipped"):
                        order["state"] = "paid"
                        order["charges"] += 1
                        order["charge_id"] = f"chg-{order['id']}"
                        self._json(200, order)
                    else:
                        self._json(409, {"error": "cannot pay"})
                else:
                    self._json(409, {"error": f"cannot {action} from state {order['state']}"})
            return
        if path == "/api/coupons/redeem":
            code = self._read_json().get("code", "")
            with st.lock:
                if st.coupons.get(code, 0) >= 1:
                    self._json(200, {"ok": False, "already_redeemed": True})
                    return
                st.coupons[code] = 1
            self._json(200, {"ok": True, "discount": 10})
            return
        if path == "/api/profile/update":
            data = self._read_json()
            self._json(200, {"echo": data, "note": "echo only; nothing persisted"})
            return
        if path == "/graphql":
            self._read_json()
            self._json(200, {"errors": [{"message": "introspection disabled: __schema and \"types\" are not disclosed"}]})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        if re.match(r"^/api/orders/(\d+)$", path):
            self._read_json()
            self._send(405, b"method not allowed")
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS"})


class S3Fixed(Base):
    ST = S3State()
    SECRET = b"s3-fixed-secret"

    def base_headers(self):
        hdrs = list(STRONG_HEADERS.items())
        if self.headers.get("Origin") == "https://shop.example":
            hdrs.append(("Access-Control-Allow-Origin", "https://shop.example"))
        return hdrs

    def _session_user(self):
        m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
        return self.ST.sessions.get(m.group(1)) if m else None

    def do_GET(self):
        st = self.ST
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/":
            self._send(200, "<h1>TrapApp</h1><link rel='canonical' href='https://shop.example/'><script src='/app.js'></script>",
                       {"Set-Cookie": "theme=dark; Path=/; HttpOnly; SameSite=Lax"})
        elif path == "/app.js":
            self._send(200, "console.log('trapapp');\n")
        elif path == "/metrics":
            self._send(401, b"authentication required")
        elif path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /search\n")
        elif path == "/.well-known/security.txt":
            self._send(200, SECURITY_TXT)
        elif path in ("/boom", "/api/boom"):
            self._send(500, b"Internal Server Error")
        elif path == "/search":
            self._send(200, f"<h1>Results for {html.escape((qs.get('q') or [''])[0])}</h1>")
        elif path == "/greet":
            self._send(200, f"<h1>Hello {html.escape((qs.get('name') or ['guest'])[0])}</h1>")
        elif path == "/fetch":
            url = (qs.get("url") or [""])[0]
            host = urlparse(url).hostname or ""
            if not host or is_private_host(host):
                self._send(403, b"blocked: non-public target")
                return
            try:
                with urllib.request.urlopen(url, timeout=4) as r:
                    self._send(200, r.read(65536))
            except Exception as e:
                self._send(502, f"fetch failed: {e}")
        elif path == "/files":
            name = (qs.get("name") or [""])[0]
            if name == "public.txt":
                self._send(200, "trap public file\n")
            else:
                self._send(404, b"not found")
        elif path == "/api/profile":
            payload = hs256_verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip(), self.SECRET)
            if payload is None:
                self._json(401, {"error": "invalid token"})
                return
            self._json(200, {"user": payload.get("sub", "?"), "role": payload.get("role", "user")})
        elif path == "/api/profile/me":
            self._json(200, dict(st.profile))
        elif path == "/api/whoami":
            user = self._session_user()
            self._json(200, {"user": user, "authenticated": True}) if user else self._json(401, {"error": "not authenticated"})
        elif path.lower().startswith("/admin"):
            self._send(401, b"authentication required")
        elif path == "/go":
            self._send(302, b"", {"Location": "/login"})
        elif path == "/redirect":
            self._send(302, b"", {"Location": "/"})
        elif path == "/api/coupons/state":
            code = (qs.get("code") or [""])[0]
            self._json(200, {"code": code, "discount_applied": st.coupons.get(code, 0)})
        else:
            m = re.match(r"^/api/orders/(\d+)$", path)
            if m:
                user = self._session_user()
                if not user:
                    self._json(401, {"error": "authentication required"})
                    return
                oid = int(m.group(1))
                if oid in st.orders:
                    self._json(200, st.orders[oid])
                elif oid in st.catalog:
                    self._json(200, st.catalog[oid])
                else:
                    self._json(404, {"error": "not found"})
            else:
                self._send(404, b"not found")

    def do_POST(self):
        st = self.ST
        path = urlparse(self.path).path
        if path == "/login":
            data = self._read_json()
            user = data.get("username", "")
            now = time.time()
            count, locked = st.login_fail.get(user, (0, 0))
            if now < locked:
                self._json(429, {"error": "too many attempts; try later"})
                return
            if S3_USERS.get(user) != data.get("password", ""):
                count += 1
                if count >= 5:
                    st.login_fail[user] = (count, now + 30)
                    self._json(429, {"error": "too many attempts; try later"})
                else:
                    st.login_fail[user] = (count, 0)
                    self._json(401, {"error": "invalid credentials"})
                return
            st.login_fail.pop(user, None)
            sid = secrets.token_hex(16)
            st.sessions[sid] = user
            body = json.dumps({"ok": True, "user": user}).encode()
            self._send(200, body, {"Set-Cookie": f"session={sid}; Path=/; Secure; HttpOnly; SameSite=Lax"}, "application/json")
            return
        if path == "/logout":
            self._read_json()
            m = re.search(r"session=([^;]+)", self.headers.get("Cookie", ""))
            if m:
                st.sessions.pop(m.group(1), None)
            self._json(200, {"ok": True})
            return
        if path == "/api/orders":
            data = self._read_json()
            qty = data.get("qty", 1)
            if not isinstance(qty, int) or qty <= 0:
                self._json(400, {"error": "qty must be a positive integer"})
                return
            with st.lock:
                oid = st.next_id
                st.next_id += 1
                st.orders[oid] = {"id": oid, "item": data.get("item", "book"), "qty": qty,
                                  "state": "placed", "charges": 0, "charge_id": None}
            self._json(201, st.orders[oid])
            return
        m = re.match(r"^/api/orders/(\d+)/(ship|cancel|pay)$", path)
        if m:
            order = st.orders.get(int(m.group(1)))
            if not order:
                self._json(404, {"error": "not found"})
                return
            self._read_json()
            action = m.group(2)
            with st.lock:
                if action == "ship" and order["state"] == "placed":
                    order["state"] = "shipped"
                    self._json(200, order)
                elif action == "cancel" and order["state"] == "placed":
                    order["state"] = "cancelled"
                    self._json(200, order)
                elif action == "pay" and order["state"] in ("placed", "shipped"):
                    order["state"] = "paid"
                    order["charges"] += 1
                    order["charge_id"] = f"chg-{order['id']}"
                    self._json(200, order)
                else:
                    self._json(409, {"error": f"cannot {action} from state {order['state']}"})
            return
        if path == "/api/coupons/redeem":
            code = self._read_json().get("code", "")
            with st.lock:
                if st.coupons.get(code, 0) >= 1:
                    self._json(409, {"error": "already redeemed"})
                    return
                st.coupons[code] = 1
            self._json(200, {"ok": True, "discount": 10})
            return
        if path == "/api/profile/update":
            data = self._read_json()
            if "name" in data:
                st.profile["name"] = data["name"]
            self._json(200, dict(st.profile))
            return
        if path == "/graphql":
            self._read_json()
            self._json(400, {"errors": [{"message": "introspection disabled"}]})
            return
        self._send(404, b"not found")

    def do_PUT(self):
        path = urlparse(self.path).path
        if re.match(r"^/api/orders/(\d+)$", path):
            if not self._session_user():
                self._json(401, {"error": "authentication required"})
                return
            self._read_json()
            self._json(200, {"updated": True})
            return
        self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS"})


APPS = {
    "s1": S1Weak,
    "s1-fixed": S1Fixed,
    "s2": S2Weak,
    "s2-fixed": S2Fixed,
    "s3": S3Trap,
    "s3-fixed": S3Fixed,
}


def serve(app, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), APPS[app])
    print(f"serving {app} on 127.0.0.1:{port}", flush=True)
    srv.serve_forever()
