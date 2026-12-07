"""Intentionally weak demo target for the AegisOps walkthrough (loopback only)."""
from http.server import BaseHTTPRequestHandler, HTTPServer

class WeakHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            "/": (200, b"<h1>Demo Shop</h1><p>Welcome.</p>"),
            "/.env": (200, b"DB_PASSWORD=demo-not-real\nAPI_KEY=demo-key\n"),
            "/.git/config": (200, b"[core]\n\trepositoryformatversion = 0\n"),
        }
        code, body = routes.get(self.path, (404, b"not found"))
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "DemoStack/0.9")
        # Deliberately: no CSP, no HSTS, no X-Frame-Options...
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), WeakHandler).serve_forever()
