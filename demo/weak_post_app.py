"""Weak/fixed POST-injection target for the v12 eval (loopback only).

Weak mode seeds three POST-body injection classes v11 could not see:
  1. POST form SQLi   — /search (form field q, string-concat SQL)
  2. POST JSON SQLi   — /api/search (JSON q, string-concat SQL)
  3. NoSQL operator   — /api/login (JSON; dict operators honored,
     auth bypass            Mongo-style $ne/$gt/$eq semantics emulated)

Fixed mode is the same app remediated: parameterized queries and
non-string credential rejection. The v12 probes must fire on weak
and stay silent on fixed — the false-positive proof.
"""
import json, sqlite3, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

MODE = sys.argv[1] if len(sys.argv) > 1 else "weak"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8891

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE products (id INTEGER, name TEXT)")
DB.executemany("INSERT INTO products VALUES (?, ?)",
               [(1, "apple"), (2, "banana"), (3, "cherry")])
USERS = [{"username": "admin", "password": "s3cret-admin"},
         {"username": "alice", "password": "wonderland"}]


def search(q):
    if MODE == "weak":
        cur = DB.execute(f"SELECT name FROM products WHERE name LIKE '%{q}%'")
    else:
        cur = DB.execute("SELECT name FROM products WHERE name LIKE ?",
                         (f"%{q}%",))
    return [r[0] for r in cur.fetchall()]


def _mongo_match(stored, supplied):
    """Emulated Mongo equality: dict values are operators in weak mode."""
    if MODE == "fixed" and not isinstance(supplied, str):
        return False
    if isinstance(supplied, dict):
        for op, val in supplied.items():
            if op == "$ne" and stored == val:
                return False
            if op == "$gt" and not (stored > (val or "")):
                return False
            if op == "$eq" and stored != val:
                return False
            if op == "$regex" and not stored.startswith(val.lstrip("^")):
                return False
        return True
    return stored == supplied


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<h1>PostShop</h1>"
                            "<form method='POST' action='/search'>"
                            "<input name='q'><input type='submit'></form>"
                            "<form method='POST' action='/api/login'>"
                            "<input name='username'><input name='password' type='password'>"
                            "<input type='submit'></form>", "text/html")
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        ctype = self.headers.get("Content-Type", "")
        try:
            if self.path == "/search":
                q = parse_qs(raw).get("q", [""])[0]
                rows = search(q)
                self._send(200, "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>",
                           "text/html")
            elif self.path == "/api/search":
                q = str(json.loads(raw or "{}").get("q", ""))
                self._send(200, json.dumps({"results": search(q)}))
            elif self.path == "/api/login":
                if "application/json" in ctype:
                    data = json.loads(raw or "{}")
                    user, pw = data.get("username"), data.get("password")
                else:
                    form = parse_qs(raw)
                    user = form.get("username", [""])[0]
                    pw = form.get("password", [""])[0]
                if MODE == "fixed" and not (isinstance(user, str) and isinstance(pw, str)):
                    self._send(400, json.dumps({"error": "credentials must be strings"}))
                    return
                for u in USERS:
                    if _mongo_match(u["username"], user) and _mongo_match(u["password"], pw):
                        self._send(200, json.dumps(
                            {"success": True, "token": "tok-" + u["username"],
                             "welcome": u["username"]}))
                        return
                self._send(401, json.dumps({"error": "invalid credentials"}))
            else:
                self._send(404, json.dumps({"error": "not found"}))
        except sqlite3.Error as e:
            # Weak mode leaks the DB error (the error-differential leg);
            # fixed mode never reaches here (parameterized).
            self._send(500, json.dumps(
                {"error": f"sqlite3.OperationalError: {e} — near syntax error"}))
        except Exception as e:
            self._send(400, json.dumps({"error": str(e)}))


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
