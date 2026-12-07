"""Fixed demo target: the same shop after AegisOps remediation (loopback only).

Used by the verify loop: every finding the weak target triggers must be
resolved here, with no regressions.
"""
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "private, no-store",
}

class FixedHandler(BaseHTTPRequestHandler):
    def _send(self, code, body, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Set-Cookie", "session=demo-session; Path=/; Secure; HttpOnly; SameSite=Lax")
        origin = self.headers.get("Origin", "")
        if origin == "https://shop.example":
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/":
            self._send(200, b"<h1>Demo Shop</h1><p>Welcome.</p>")
        elif path == "/search":
            q = html.escape((qs.get("q") or [""])[0])
            self._send(200, f"<h1>Results for {q}</h1>".encode())
        elif path == "/redirect":
            nxt = (qs.get("next") or ["/"])[0]
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = "/"
            self._send(302, b"", {"Location": nxt})
        elif path == "/.well-known/security.txt":
            self._send(200, b"Contact: mailto:security@shop.example\nExpires: 2027-12-31T00:00:00.000Z\n")
        else:
            self._send(404, b"not found")

    def do_OPTIONS(self):
        self._send(200, b"", {"Allow": "GET, POST, OPTIONS"})

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8766), FixedHandler).serve_forever()
