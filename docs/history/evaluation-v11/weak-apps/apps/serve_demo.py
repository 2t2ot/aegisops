"""Serve demo-estate handlers (weak/fixed/legacy/partial/TLS) fresh per process."""
import os, ssl, sys, threading
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, ROOT)  # v11 eval: live demo handlers from project root

from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from demo.variant_targets import LegacyHandler, PartiallyFixedHandler

HANDLERS = {
    "weak": WeakHandler,
    "fixed": FixedHandler,
    "legacy": LegacyHandler,
    "partial": PartiallyFixedHandler,
}

if __name__ == "__main__":
    app, port = sys.argv[1], int(sys.argv[2])
    tls = len(sys.argv) > 3 and sys.argv[3] == "--tls"
    cert_dir = sys.argv[4] if len(sys.argv) > 4 else "/tmp/aegisops-tls-eval"
    handler = HANDLERS[app]
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    if tls:
        os.makedirs(cert_dir, exist_ok=True)
        from demo.tls_target import generate_demo_cert
        cert, key = generate_demo_cert(cert_dir, days=10)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
        except Exception:
            pass
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        print(f"serving {app} TLS on 127.0.0.1:{port} cert={cert}", flush=True)
    else:
        print(f"serving {app} on 127.0.0.1:{port}", flush=True)
    server.serve_forever()
