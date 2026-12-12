"""Intentionally weak demo target for the AegisOps walkthrough (loopback only).

Every weakness here maps to a real AegisOps probe; demo/fixed_target_server.py
is the same shop after remediation, used by the verify loop.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

class WeakHandler(BaseHTTPRequestHandler):
    def _send(self, code, body, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "DemoStack/0.9")
        self.send_header("Set-Cookie", "session=demo-session; Path=/")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Cache-Control", "public, max-age=3600")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        routes = {
            "/": (200, b"<h1>Demo Shop</h1><p>Welcome.</p>"),
            "/.env": (200, b"DB_PASSWORD=demo-not-real\nAPI_KEY=demo-key\n"),
            "/.git/config": (200, b"[core]\n\trepositoryformatversion = 0\n"),
            "/actuator/env": (200, b'{"propertySources":[{"name":"demo","properties":{"db.password":{"value":"demo"}}}]}'),
            "/server-status": (200, b"<h1>Apache Server Status</h1><p>demo</p>"),
            "/files/": (200, b"<title>Index of /files</title><h1>Index of /files</h1><a href='backup.sql'>backup.sql</a>"),
        }
        if path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(200, f"<h1>Results for {q}</h1>".encode())
            return
        if path == "/redirect":
            nxt = (qs.get("next") or ["/"])[0]
            self._send(302, b"", {"Location": nxt})
            return
        code, body = routes.get(path, (404, b"not found"))
        self._send(code, body)

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS, TRACE, PUT, DELETE"})

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), WeakHandler).serve_forever()
