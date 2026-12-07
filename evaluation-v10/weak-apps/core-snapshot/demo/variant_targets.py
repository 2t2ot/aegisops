"""Estate variant targets (v10): partially-fixed and legacy shops.

The estate demo runs four targets: weak, fixed, partially-fixed (headers
weakened by value + IDOR left open — the classic "we added CSP" half-fix),
and legacy (exposed files cleaned up, everything else still weak).
Loopback only.
"""
import json
import re

from demo.fixed_target_server import FixedHandler, ORDERS
from demo.target_server import WeakHandler

EXPOSED = {"/.env", "/.git/config", "/.git/HEAD", "/actuator/env",
           "/server-status", "/.aws/credentials", "/backup.sql"}


class PartiallyFixedHandler(FixedHandler):
    """Half-remediated: strong-looking headers with weak VALUES, IDOR open."""

    def _send(self, code, body, extra=None, ctype="text/html"):
        extra = dict(extra or {})
        cookie = extra.pop("Set-Cookie",
                           "session=demo-session; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        # Weak-value CSP: present, but wildcard + unsafe-inline (header-values probe).
        self.send_header("Content-Security-Policy", "default-src * 'unsafe-inline'")
        self.send_header("Strict-Transport-Security", "max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "unsafe-url")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Set-Cookie", cookie)
        self.send_header("X-Request-Id", "req-partial-demo")
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m:
            order = ORDERS.get(int(m.group(1)))
            if order:
                self._json(200, order)  # half-fix: IDOR left open
            else:
                self._json(404, {"error": "not found"})
            return
        super().do_GET()

    def do_PUT(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        if re.match(r"^/api/orders/(\d+)$", path):
            self._read_json()
            self._json(200, {"updated": True})  # unauthenticated write remains
            return
        self._send(404, b"not found")


class LegacyHandler(WeakHandler):
    """Legacy shop: exposed files cleaned up years ago; the rest never fixed."""

    def do_GET(self):
        from urllib.parse import urlparse
        path = urlparse(self.path).path
        if path in EXPOSED:
            self._send(404, b"not found")
            return
        super().do_GET()
