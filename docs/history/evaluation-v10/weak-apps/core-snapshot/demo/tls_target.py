"""TLS demo target (v10): the weak shop over HTTPS with a self-signed,
short-lived certificate and legacy protocol versions enabled where the
platform permits. Gives the deep TLS probe real findings to prove
(A02 closure): self-signed + expiry window + protocol matrix.

Certificate is generated at runtime with openssl (loopback demo only);
if openssl is unavailable the module raises and callers skip honestly.
"""
import os
import ssl
import subprocess
import tempfile
from http.server import ThreadingHTTPServer

from demo.target_server import WeakHandler


def generate_demo_cert(directory, days=10):
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", str(days),
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True)
    return cert, key


def serve_tls_weak(port):
    """Start the weak shop over HTTPS. Returns (server, base_url)."""
    tmp = tempfile.mkdtemp(prefix="aegisops-tls-")
    cert, key = generate_demo_cert(tmp)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
    except Exception:
        pass  # platform refuses legacy versions; matrix will show refused
    server = ThreadingHTTPServer(("127.0.0.1", port), WeakHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    import threading
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"https://127.0.0.1:{port}"
