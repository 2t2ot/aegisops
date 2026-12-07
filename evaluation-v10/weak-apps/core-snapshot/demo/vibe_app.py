"""Seeded "vibe-coded" demo app (v10): the mistakes AI generators ship.

Weak twin plants: an OpenAI-style key + a Supabase service_role JWT in
the client JS bundle, an anon-readable Supabase-style table (RLS open),
and an unauthenticated Firebase-style JSON endpoint (open rules).
Fixed twin: keys moved server-side (anon key only in JS), RLS enforced
(401 for anon), Firebase rules closed (401). Loopback only; all keys
are synthetic demo values, never real credentials.
"""
import base64
import json
from http.server import BaseHTTPRequestHandler


def _jwt(role):
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'role': role, 'iss': 'demo'})}.demo-signature"


ANON_KEY = _jwt("anon")
SERVICE_ROLE_KEY = _jwt("service_role")
FAKE_OPENAI_KEY = "sk-proj-demoAegisOpsVibeCodedKey000000000000"

WEAK_JS = f"""// vibe-coded shop frontend (demo)
const OPENAI_KEY = "{FAKE_OPENAI_KEY}";
const SUPABASE_URL = "http://127.0.0.1:8795";
const SUPABASE_KEY = "{SERVICE_ROLE_KEY}";  // oops: service_role in the browser
fetch(SUPABASE_URL + "/rest/v1/users", {{headers: {{apikey: SUPABASE_KEY}}}});
"""
FIXED_JS = f"""// vibe-coded shop frontend (fixed demo)
const SUPABASE_URL = "http://127.0.0.1:8796";
const SUPABASE_ANON_KEY = "{ANON_KEY}";  // anon key only; provider calls go through our server
fetch(SUPABASE_URL + "/rest/v1/users", {{headers: {{apikey: SUPABASE_ANON_KEY}}}});
"""

USERS = [{"id": 1, "email": "alice@example.com"}, {"id": 2, "email": "bob@example.com"}]


class _VibeBase(BaseHTTPRequestHandler):
    weak = True

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, "<h1>Vibe Shop</h1><script src='/static/app.js'></script>", "text/html")
        elif path == "/static/app.js":
            self._send(200, WEAK_JS if self.weak else FIXED_JS, "application/javascript")
        elif path.startswith("/rest/v1/"):
            if self.weak:
                self._send(200, USERS)  # RLS open: anon reads rows
            else:
                self._send(401, {"message": "permission denied: RLS policy"})
        elif path in ("/users.json", "/.json"):
            if self.weak:
                self._send(200, {"users": USERS})  # Firebase rules open
            else:
                self._send(401, {"error": "Permission denied"})
        elif path == "/.well-known/security.txt":
            self._send(200, "Contact: mailto:security@vibe.example\nExpires: 2027-12-31T00:00:00.000Z\n"
                            "Encryption: https://vibe.example/pgp\nPreferred-Languages: en\n"
                            "Canonical: https://vibe.example/.well-known/security.txt\n"
                            "Policy: https://vibe.example/policy\n", "text/plain")
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


class VibeWeakHandler(_VibeBase):
    weak = True


class VibeFixedHandler(_VibeBase):
    weak = False
